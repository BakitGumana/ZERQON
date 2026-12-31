package auth

// Login credentials at rest (part of the login agent): the operator's own
// test credentials for authorized targets, sealed with the same AES-256-GCM
// master key as every other secret, so the credentialed login driver can
// re-mint a session when the saved one expires without the operator re-typing
// a password. Listing is redacted by design: the password only ever leaves
// the store through an explicit Get that a login run consumes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/graph"
)

// credLoginsKey is the single sealed record that holds the host->credential
// map. One blob keeps the store self-contained over Set/Get/Delete without a
// prefix query; writes are serialized by the store's mutex.
const credLoginsKey = "login_credentials"

// SealedKV is the sealed key/value surface the credential store needs.
// *SecretsStore satisfies it; tests supply an in-memory fake.
type SealedKV interface {
	Set(ctx context.Context, name string, value []byte) error
	Get(ctx context.Context, name string) ([]byte, error)
	Delete(ctx context.Context, name string) error
}

// LoginCredential is one target's stored test login. Password is a secret:
// List never returns it, Get does.
type LoginCredential struct {
	Host             string    `json:"host"`
	LoginURL         string    `json:"login_url,omitempty"`
	Username         string    `json:"username"`
	Password         string    `json:"password"`
	UsernameSelector string    `json:"username_selector,omitempty"`
	PasswordSelector string    `json:"password_selector,omitempty"`
	SubmitSelector   string    `json:"submit_selector,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// LoginSummary is the redacted view the console lists: which hosts have a
// saved login, never the password.
type LoginSummary struct {
	Host         string    `json:"host"`
	Username     string    `json:"username"`
	LoginURL     string    `json:"login_url,omitempty"`
	HasSelectors bool      `json:"has_selectors"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// CredentialStore seals the operator's test logins per host.
type CredentialStore struct {
	mu sync.Mutex
	kv SealedKV
}

// NewCredentialStore wraps a sealed key/value store.
func NewCredentialStore(kv SealedKV) *CredentialStore {
	return &CredentialStore{kv: kv}
}

// normalizeHost reduces a target or URL to a bare lowercase hostname, so a
// login saved as "https://App.Example.com/login" is found by "app.example.com".
func normalizeHost(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", errors.New("auth: empty host")
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", err
	}
	h := strings.ToLower(u.Hostname())
	if h == "" {
		return "", errors.New("auth: target has no hostname")
	}
	return h, nil
}

// load reads and unseals the host->credential map (empty when none stored).
func (c *CredentialStore) load(ctx context.Context) (map[string]LoginCredential, error) {
	raw, err := c.kv.Get(ctx, credLoginsKey)
	if errors.Is(err, graph.ErrNotFound) {
		return map[string]LoginCredential{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]LoginCredential{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("auth: login store corrupt: %w", err)
		}
	}
	return m, nil
}

func (c *CredentialStore) save(ctx context.Context, m map[string]LoginCredential) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return c.kv.Set(ctx, credLoginsKey, raw)
}

// PutLogin stores (or replaces) the credential for a host. Host is derived
// from Host or LoginURL; username and password are required.
func (c *CredentialStore) PutLogin(ctx context.Context, cred *LoginCredential) (*LoginSummary, error) {
	if cred == nil {
		return nil, errors.New("auth: nil credential")
	}
	src := cred.Host
	if src == "" {
		src = cred.LoginURL
	}
	host, err := normalizeHost(src)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cred.Username) == "" || cred.Password == "" {
		return nil, errors.New("auth: login needs a username and a password")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	rec := *cred
	rec.Host = host
	rec.UpdatedAt = time.Now().UTC()
	m[host] = rec
	if err := c.save(ctx, m); err != nil {
		return nil, err
	}
	s := summaryOf(rec)
	return &s, nil
}

// GetLogin returns the full credential for a host, or (nil, nil) when none is
// stored.
func (c *CredentialStore) GetLogin(ctx context.Context, target string) (*LoginCredential, error) {
	host, err := normalizeHost(target)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	rec, ok := m[host]
	if !ok {
		return nil, nil
	}
	return &rec, nil
}

// ListLogins returns the redacted summaries (no passwords).
func (c *CredentialStore) ListLogins(ctx context.Context) ([]LoginSummary, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]LoginSummary, 0, len(m))
	for _, rec := range m {
		out = append(out, summaryOf(rec))
	}
	return out, nil
}

// DeleteLogin removes a host's stored credential (a no-op when absent).
func (c *CredentialStore) DeleteLogin(ctx context.Context, target string) error {
	host, err := normalizeHost(target)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m, err := c.load(ctx)
	if err != nil {
		return err
	}
	if _, ok := m[host]; !ok {
		return nil
	}
	delete(m, host)
	return c.save(ctx, m)
}

func summaryOf(rec LoginCredential) LoginSummary {
	return LoginSummary{
		Host:         rec.Host,
		Username:     rec.Username,
		LoginURL:     rec.LoginURL,
		HasSelectors: rec.UsernameSelector != "" && rec.PasswordSelector != "",
		UpdatedAt:    rec.UpdatedAt,
	}
}
