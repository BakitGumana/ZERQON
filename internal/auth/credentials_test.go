package auth

import (
	"context"
	"testing"

	"github.com/BakitGumana/zerqon/internal/graph"
)

// memKV is an in-memory SealedKV so the credential store is testable without
// Postgres. It stores plaintext; sealing is SecretsStore's job and is tested
// there.
type memKV struct{ m map[string][]byte }

func newMemKV() *memKV { return &memKV{m: map[string][]byte{}} }

func (k *memKV) Set(_ context.Context, name string, v []byte) error {
	k.m[name] = append([]byte(nil), v...)
	return nil
}
func (k *memKV) Get(_ context.Context, name string) ([]byte, error) {
	v, ok := k.m[name]
	if !ok {
		return nil, graph.ErrNotFound
	}
	return v, nil
}
func (k *memKV) Delete(_ context.Context, name string) error {
	delete(k.m, name)
	return nil
}

func TestCredentialStoreRoundTripAndRedaction(t *testing.T) {
	ctx := context.Background()
	cs := NewCredentialStore(newMemKV())

	// Host is derived from the login URL, lowercased.
	sum, err := cs.PutLogin(ctx, &LoginCredential{
		LoginURL: "https://App.Example.com/login", Username: "alice", Password: "s3cret",
		UsernameSelector: "#u", PasswordSelector: "#p",
	})
	if err != nil {
		t.Fatalf("PutLogin: %v", err)
	}
	if sum.Host != "app.example.com" || sum.Username != "alice" || !sum.HasSelectors {
		t.Fatalf("summary: %+v", sum)
	}

	// Get returns the full credential (password included); found by bare host.
	got, err := cs.GetLogin(ctx, "app.example.com")
	if err != nil || got == nil {
		t.Fatalf("GetLogin: %v %+v", err, got)
	}
	if got.Password != "s3cret" || got.Host != "app.example.com" {
		t.Fatalf("got: %+v", got)
	}

	// List is redacted: it carries no password field value.
	list, err := cs.ListLogins(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListLogins: %v len=%d", err, len(list))
	}
	// LoginSummary has no password field at all, so redaction is structural.

	// A missing host is (nil, nil), not an error.
	none, err := cs.GetLogin(ctx, "other.example.com")
	if err != nil || none != nil {
		t.Fatalf("missing host should be (nil,nil): %v %+v", err, none)
	}

	// Delete removes it.
	if err := cs.DeleteLogin(ctx, "https://app.example.com/anything"); err != nil {
		t.Fatalf("DeleteLogin: %v", err)
	}
	after, _ := cs.GetLogin(ctx, "app.example.com")
	if after != nil {
		t.Fatalf("still present after delete: %+v", after)
	}
}

func TestCredentialStoreRequiresUserAndPass(t *testing.T) {
	ctx := context.Background()
	cs := NewCredentialStore(newMemKV())
	if _, err := cs.PutLogin(ctx, &LoginCredential{Host: "t.example", Username: "alice"}); err == nil {
		t.Fatal("want error when password is empty")
	}
	if _, err := cs.PutLogin(ctx, &LoginCredential{Host: "", Username: "alice", Password: "x"}); err == nil {
		t.Fatal("want error when host cannot be derived")
	}
}
