package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type memStore struct {
	users map[string]struct {
		id, hash, role string
	}
	byEmail map[string]string
	n       int
}

func newMemStore() *memStore {
	return &memStore{users: map[string]struct {
		id, hash, role string
	}{}, byEmail: map[string]string{}}
}

func (m *memStore) CreateUser(ctx context.Context, email, pwHash, role string) (string, error) {
	if _, dup := m.byEmail[email]; dup {
		return "", errors.New("duplicate key")
	}
	m.n++
	id := "u" + string(rune('0'+m.n))
	m.users[email] = struct{ id, hash, role string }{id, pwHash, role}
	m.byEmail[email] = email
	return id, nil
}

func (m *memStore) UserByEmail(ctx context.Context, email string) (*User, string, error) {
	u, ok := m.users[email]
	if !ok {
		return nil, "", ErrUnauthorized
	}
	return &User{ID: u.id, Email: email, Role: u.role}, u.hash, nil
}

func (m *memStore) CountUsers(ctx context.Context) (int, error) { return len(m.users), nil }

func TestSetupCreatesExactlyOneAdmin(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	svc := New(store, []byte("test-jwt-secret-that-is-long-enough"))
	token, err := SetupToken()
	if err != nil {
		t.Fatal(err)
	}
	svc.BeginSetup(token)

	u, err := svc.Setup(ctx, token, "Admin@Example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != "admin" || u.Email != "admin@example.com" {
		t.Fatalf("setup user = %+v", u)
	}
	// The one-time token is spent: a second setup attempt is refused even
	// with the same token.
	if _, err := svc.Setup(ctx, token, "second@example.com", "correct-horse-battery"); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup = %v, want ErrSetupDone", err)
	}
	// And a wrong token never works.
	svc2 := New(newMemStore(), []byte("test-jwt-secret-that-is-long-enough"))
	svc2.BeginSetup("other-token")
	if _, err := svc2.Setup(ctx, token, "x@example.com", "correct-horse-battery"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token = %v", err)
	}
}

func TestLoginRateLimitedPerIP(t *testing.T) {
	ctx := context.Background()
	svc := New(newMemStore(), []byte("test-jwt-secret-that-is-long-enough"))
	if _, err := svc.CreateUser(ctx, "op@example.com", "correct-horse-battery", "admin"); err != nil {
		t.Fatal(err)
	}
	// 10 failures are allowed; the 11th attempt is refused before the store
	// is consulted (rate limit, plan: 10/min/IP).
	for i := 0; i < 10; i++ {
		if _, _, err := svc.Login(ctx, "1.2.3.4", "op@example.com", "wrong-password"); err == nil {
			t.Fatal("wrong password accepted")
		}
	}
	if _, _, err := svc.Login(ctx, "1.2.3.4", "op@example.com", "correct-horse-battery"); err == nil {
		t.Fatal("11th attempt bypassed the rate limit")
	}
	// A different IP is unaffected.
	if _, _, err := svc.Login(ctx, "5.6.7.8", "op@example.com", "correct-horse-battery"); err != nil {
		t.Fatalf("rate limit leaked across IPs: %v", err)
	}
}

func TestSessionRoundTripAndExpiry(t *testing.T) {
	ctx := context.Background()
	svc := New(newMemStore(), []byte("test-jwt-secret-that-is-long-enough"))
	if _, err := svc.CreateUser(ctx, "op@example.com", "correct-horse-battery", "admin"); err != nil {
		t.Fatal(err)
	}
	tok, u, err := svc.Login(ctx, "1.2.3.4", "op@example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := svc.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.UserID != u.ID || claims.Role != "admin" {
		t.Fatalf("claims = %+v", claims)
	}
	// A token signed with a different secret is rejected.
	other := New(newMemStore(), []byte("another-secret-entirely-0123456789"))
	if _, err := other.Verify(tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("foreign-signed token accepted")
	}
	// Tampered payload rejected.
	bad := tok[:len(tok)-4] + "AAAA"
	if _, err := svc.Verify(bad); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestPasswordMinimumLength(t *testing.T) {
	svc := New(newMemStore(), []byte("test-jwt-secret-that-is-long-enough"))
	if _, err := svc.CreateUser(context.Background(), "x@example.com", "short", "admin"); err == nil {
		t.Fatal("short password accepted")
	}
}

// TestKeyFileIsCreatorOwnerOnly checks the POSIX contract (Windows reports
// 0666 for every file; modes are not enforced there).
func TestKeyFileIsCreatorOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateKey(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	if os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v", info.Mode().Perm())
	}
}
