package traffic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// ErrNotFound is returned for an unknown traffic id.
var ErrNotFound = errors.New("traffic: not found")

// Store persists the traffic index and the raw request/response blobs.
// Get returns the index row plus both raw bodies; quote verification and
// replay read from here.
type Store interface {
	Put(ctx context.Context, rec *Record, rawReq, rawResp []byte) error
	Get(ctx context.Context, id string) (*Record, []byte, []byte, error)
	List(ctx context.Context, taskID string, limit int) ([]Record, error)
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
	rec, ok := m.byID[id]
	if !ok {
		return nil, nil, nil, ErrNotFound
	}
	cp := *rec
	return &cp, m.rawReq[id], m.rawResp[id], nil
}

func (m *MemoryStore) List(ctx context.Context, taskID string, limit int) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Record, 0, len(m.order))
	for _, id := range m.order {
		rec := m.byID[id]
		if taskID != "" && rec.TaskID != taskID {
			continue
		}
		out = append(out, *rec)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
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
