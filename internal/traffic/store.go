package traffic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// ErrNotFound is returned for an unknown traffic id.
var ErrNotFound = errors.New("traffic: not found")

// ErrAmbiguous is returned when an id prefix matches more than one exchange.
var ErrAmbiguous = errors.New("traffic: ambiguous id prefix - pass the full id")

// Store persists the traffic index and the raw request/response blobs.
// Get returns the index row plus both raw bodies; quote verification and
// replay read from here.
type Store interface {
	Put(ctx context.Context, rec *Record, rawReq, rawResp []byte) error
	Get(ctx context.Context, id string) (*Record, []byte, []byte, error)
	List(ctx context.Context, taskID string, limit int) ([]Record, error)
	// Query is the console's filtered listing (gap-closure G1.2): newest
	// first, newest = last Put.
	Query(ctx context.Context, f QueryFilter) ([]Record, error)
	// Prune deletes records older than the cutoff, keeping the ids the
	// keep func protects (bound evidence never loses its exchange).
	// Returns the number of records deleted (D2, retention sweeper).
	Prune(ctx context.Context, cutoff time.Time, keep func(id string) bool) (int, error)
}

// QueryFilter selects traffic rows for the console's traffic page. Zero
// fields are wildcards; Limit <= 0 defaults to 200.
type QueryFilter struct {
	TaskID      string
	Method      string
	URLContains string
	Limit       int
}

// MemoryStore keeps everything in RAM. Used by tests and the offline engine.
type MemoryStore struct {
	mu      sync.RWMutex
	byID    map[string]*Record
	rawReq  map[string][]byte
	rawResp map[string][]byte
	order   []string
}

// NewMemoryStore returns an empty in-memory traffic store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		byID:    map[string]*Record{},
		rawReq:  map[string][]byte{},
		rawResp: map[string][]byte{},
	}
}

func (m *MemoryStore) Put(ctx context.Context, rec *Record, rawReq, rawResp []byte) error {
	if rec == nil {
		return errors.New("traffic: nil record")
	}
	if rec.ID == "" {
		rec.ID = graph.NewID()
	}
	if rec.StartedAt.IsZero() {
		rec.StartedAt = time.Now().UTC()
	}
	if rec.ReqBlob == "" {
		rec.ReqBlob = rec.ID + "-req"
	}
	if rec.RespBlob == "" {
		rec.RespBlob = rec.ID + "-resp"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byID[rec.ID]; !exists {
		m.order = append(m.order, rec.ID)
	}
	cp := *rec
	m.byID[rec.ID] = &cp
	m.rawReq[rec.ID] = append([]byte(nil), rawReq...)
	m.rawResp[rec.ID] = append([]byte(nil), rawResp...)
	return nil
}

func (m *MemoryStore) Get(ctx context.Context, id string) (*Record, []byte, []byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, nil, nil, ErrNotFound
	}
	resolved := id
	if _, ok := m.byID[resolved]; !ok {
		// Unique-prefix resolution mirrors the Postgres store so short
		// ids handed back by compact listings still open.
		var matches []string
		for full := range m.byID {
			if strings.HasPrefix(full, id) {
				matches = append(matches, full)
				if len(matches) > 1 {
					break
				}
			}
		}
		switch len(matches) {
		case 0:
			return nil, nil, nil, ErrNotFound
		case 1:
			resolved = matches[0]
		default:
			return nil, nil, nil, ErrAmbiguous
		}
	}
	rec := m.byID[resolved]
	cp := *rec
	return &cp, m.rawReq[resolved], m.rawResp[resolved], nil
}

func (m *MemoryStore) List(ctx context.Context, taskID string, limit int) ([]Record, error) {
	return m.Query(ctx, QueryFilter{TaskID: taskID, Limit: limit})
}

func (m *MemoryStore) Query(ctx context.Context, f QueryFilter) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if f.Limit <= 0 {
		f.Limit = 200
	}
	method := strings.ToUpper(f.Method)
	out := make([]Record, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0 && len(out) < f.Limit; i-- {
		rec := m.byID[m.order[i]]
		if f.TaskID != "" && rec.TaskID != f.TaskID {
			continue
		}
		if method != "" && rec.Method != method {
			continue
		}
		if f.URLContains != "" && !strings.Contains(rec.URL, f.URLContains) {
			continue
		}
		out = append(out, *rec)
	}
	return out, nil
}

// Prune drops records older than the cutoff (except protected ids) from the
// index and both blob maps.
func (m *MemoryStore) Prune(_ context.Context, cutoff time.Time, keep func(id string) bool) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	kept := m.order[:0]
	for _, id := range m.order {
		rec, ok := m.byID[id]
		if !ok {
			continue
		}
		if rec.StartedAt.Before(cutoff) && (keep == nil || !keep(id)) {
			delete(m.byID, id)
			delete(m.rawReq, id)
			delete(m.rawResp, id)
			removed++
			continue
		}
		kept = append(kept, id)
	}
	m.order = kept
	return removed, nil
}

// BlobStore keeps raw bodies on disk under root (data/traffic/_blobs in
// production). Keys are flat; files are written 0600 because captured traffic
// can carry session cookies.
type BlobStore struct {
	root string
}

// NewBlobStore returns a blob store rooted at dir (created on demand).
func NewBlobStore(dir string) *BlobStore { return &BlobStore{root: dir} }

// Root exposes the directory for the console's blob reader.
func (b *BlobStore) Root() string { return b.root }

// Put writes one blob atomically (temp file + rename).
func (b *BlobStore) Put(key string, data []byte) error {
	if key == "" {
		return errors.New("traffic: empty blob key")
	}
	if err := os.MkdirAll(b.root, 0o700); err != nil {
		return fmt.Errorf("traffic: blob mkdir: %w", err)
	}
	dst := b.path(key)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("traffic: blob write: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("traffic: blob rename: %w", err)
	}
	return nil
}

// Get reads one blob.
func (b *BlobStore) Get(key string) ([]byte, error) {
	data, err := os.ReadFile(b.path(key))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("traffic: blob read: %w", err)
	}
	return data, nil
}

func (b *BlobStore) path(key string) string {
	return filepath.Join(b.root, filepath.Base(key)) // keys are flat, never paths
}

// Remove deletes one blob file (retention sweeper; best-effort by design).
func (b *BlobStore) Remove(key string) error {
	if key == "" {
		return nil
	}
	err := os.Remove(b.path(key))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}
