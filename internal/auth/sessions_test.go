package auth

// Session store: sealed at rest, redacted listings, and a wrong machine key
// cannot open a record.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestSessionStore(t *testing.T) (*SessionStore, string) {
	t.Helper()
	root := t.TempDir()
	keysDir := filepath.Join(root, "keys")
	s, err := NewSessionStore(filepath.Join(root, "sessions"), keysDir)
	if err != nil {
		t.Fatal(err)
	}
	return s, keysDir
}

func TestSessionStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestSessionStore(t)

	rec, err := s.Save(ctx, &SessionRecord{
		Host:   "App.Example.com", // normalized to lower case
		Source: SessionSourceBrowser,
		Cookie: "sid=s3cr3t; csrf=zz9",
		Bearer: "tok123",
		Headers: map[string]string{
			"X-API-Key": "key-1",
		},
		UA: "Mozilla/5.0 test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID == "" || rec.Host != "app.example.com" || rec.CreatedAt.IsZero() {
		t.Fatalf("record not normalized: %+v", rec)
	}

	// The listing is redacted: no cookie, bearer or header values.
	list, err := s.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	row := list[0]
	if row.Host != "app.example.com" || !row.HasCookie || !row.HasBearer || row.Headers != 1 {
		t.Fatalf("summary: %+v", row)
	}

	// The sealed file never carries plaintext credentials.
	sealed, err := os.ReadFile(filepath.Join(s.dir, rec.ID+".sealed"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3cr3t", "tok123", "key-1", "csrf=zz9"} {
		if strings.Contains(string(sealed), secret) {
			t.Fatalf("sealed file leaked %q", secret)
		}
	}

	// Get returns the full record for a run.
	got, err := s.Get(ctx, rec.ID)
	if err != nil || got.Cookie != "sid=s3cr3t; csrf=zz9" || got.Bearer != "tok123" || got.Headers["X-API-Key"] != "key-1" {
		t.Fatalf("get: %v %+v", err, got)
	}

	// Delete is idempotent.
	if err := s.Delete(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(ctx); len(list) != 0 {
		t.Fatalf("delete left %d rows", len(list))
	}
}

func TestSessionStoreRejectsAndSkips(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestSessionStore(t)

	// No credentials, no session.
	if _, err := s.Save(ctx, &SessionRecord{Host: "app.example.com"}); err == nil {
		t.Fatal("a credential-free session must be rejected")
	}
	// No host, no session.
	if _, err := s.Save(ctx, &SessionRecord{Cookie: "a=b"}); err == nil {
		t.Fatal("a host-free session must be rejected")
	}
	// Empty id is refused, not a directory walk.
	if _, err := s.Get(ctx, ""); err == nil {
		t.Fatal("empty id must be refused")
	}
	if _, err := s.Get(ctx, "no-such-session"); err == nil {
		t.Fatal("unknown id must be refused")
	}

	// A record sealed under another machine's key is skipped by List, not a
	// crash: a rotated key degrades the listing, never the process.
	s2, keys2 := newTestSessionStore(t)
	rec2, err := s2.Save(ctx, &SessionRecord{Host: "other.example.com", Cookie: "a=b"})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(filepath.Join(s2.dir, rec2.ID+".sealed"))
	if err != nil {
		t.Fatal(err)
	}
	// Copy the foreign record into s's directory.
	if err := os.WriteFile(filepath.Join(s.dir, rec2.ID+".sealed"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 0 {
		t.Fatalf("a foreign-keyed record must be skipped: %v %d", err, len(list))
	}
	if _, err := s.Get(ctx, rec2.ID); err == nil || !strings.Contains(err.Error(), "machine's key") {
		t.Fatalf("get with the wrong key must fail loudly: %v", err)
	}
	_ = keys2
}
