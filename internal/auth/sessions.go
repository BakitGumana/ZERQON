package auth

// Saved sessions (reference parity): the operator's captured logins (browser
// capture, extension capture, manual paste) persist encrypted at rest and
// hand off to every tier that sends authenticated requests - v2 campaigns,
// the scraper, the agent. One file per session, each sealed with the same
// AES-256-GCM master key as engine.secrets, so a stolen disk yields no
// cookie headers. Listing is redacted by design: the operator picks a
// session by host and age, and the secret bytes only ever leave the store
// through an explicit Get that a run consumes.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// newSessionID is a random, filename-safe record id.
func newSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// Session sources (who produced the capture).
const (
	SessionSourceBrowser      = "browser"      // browser-assisted login capture
	SessionSourceExtension    = "extension"    // the operator's browser extension
	SessionSourceManual       = "manual"       // pasted header
	SessionSourceCredentialed = "credentialed" // automated credentialed login
)

// SessionRecord is one saved authenticated session. Cookie/Bearer/Headers
// are secrets: List redacts them, Get does not.
type SessionRecord struct {
	ID        string            `json:"id"`
	Host      string            `json:"host"`
	Source    string            `json:"source"`
	Cookie    string            `json:"cookie,omitempty"`
	Bearer    string            `json:"bearer,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	UA        string            `json:"ua,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// SessionSummary is the redacted listing row the console renders.
type SessionSummary struct {
	ID        string    `json:"id"`
	Host      string    `json:"host"`
	Source    string    `json:"source"`
	UA        string    `json:"ua,omitempty"`
	HasCookie bool      `json:"has_cookie"`
	HasBearer bool      `json:"has_bearer"`
	Headers   int       `json:"extra_headers"`
	CreatedAt time.Time `json:"created_at"`
}

// SessionStore keeps one sealed file per session under dir.
type SessionStore struct {
	dir string
	key []byte
}

// NewSessionStore opens (creating on demand) the sealed session directory.
// The key is the machine-local master key shared with the secrets store.
func NewSessionStore(dir, keysDir string) (*SessionStore, error) {
	key, err := LoadOrCreateKey(keysDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("auth: sessions dir: %w", err)
	}
	return &SessionStore{dir: dir, key: key}, nil
}

func (s *SessionStore) path(id string) string {
	// ids are store-generated; BasePath keeps a hand-built id from escaping.
	return filepath.Join(s.dir, filepath.Base(id)+".sealed")
}

// Save persists one session (replacing an existing record with the same id)
// and returns the record with its id and timestamp filled in.
func (s *SessionStore) Save(ctx context.Context, rec *SessionRecord) (*SessionRecord, error) {
	if rec == nil {
		return nil, fmt.Errorf("auth: nil session")
	}
	rec.Host = strings.ToLower(strings.TrimSpace(rec.Host))
	if rec.Host == "" {
		return nil, fmt.Errorf("auth: session needs a host")
	}
	if rec.Cookie == "" && rec.Bearer == "" && len(rec.Headers) == 0 {
		return nil, fmt.Errorf("auth: session carries no credentials (cookie, bearer or headers)")
	}
	if rec.ID == "" {
		id, err := newSessionID()
		if err != nil {
			return nil, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Source == "" {
		rec.Source = SessionSourceManual
	}
	plain, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	sealed, err := SealWithKey(s.key, plain)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.path(rec.ID), sealed, 0o600); err != nil {
		return nil, fmt.Errorf("auth: session write: %w", err)
	}
	return rec, nil
}

// List returns every saved session, redacted, newest first.
func (s *SessionStore) List(ctx context.Context) ([]SessionSummary, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]SessionSummary, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sealed") {
			continue
		}
		rec, err := s.read(strings.TrimSuffix(e.Name(), ".sealed"))
		if err != nil {
			continue // unreadable (key rotated): skip, never crash the listing
		}
		out = append(out, rec.Summary())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Get opens one session with its secrets, for handing off to a run.
func (s *SessionStore) Get(ctx context.Context, id string) (*SessionRecord, error) {
	rec, err := s.read(id)
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// Delete removes one session (idempotent like the rest of the store).
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	err := os.Remove(s.path(id))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// read opens one sealed record.
func (s *SessionStore) read(id string) (*SessionRecord, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("auth: empty session id")
	}
	sealed, err := os.ReadFile(s.path(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("auth: no session %q", id)
		}
		return nil, err
	}
	plain, err := OpenWithKey(s.key, sealed)
	if err != nil {
		return nil, fmt.Errorf("auth: session %q cannot be opened with this machine's key", id)
	}
	var rec SessionRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return nil, fmt.Errorf("auth: session %q corrupt: %w", id, err)
	}
	return &rec, nil
}

// Summary redacts the secrets for listings.
func (r *SessionRecord) Summary() SessionSummary {
	return SessionSummary{
		ID:        r.ID,
		Host:      r.Host,
		Source:    r.Source,
		UA:        r.UA,
		HasCookie: r.Cookie != "",
		HasBearer: r.Bearer != "",
		Headers:   len(r.Headers),
		CreatedAt: r.CreatedAt,
	}
}
