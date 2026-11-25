package vuln

// v4 F2: api_security tests - the three OWASP API Top 10 checks.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestAPISecurityDataExposure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"user":"bob","email":"bob@x.test","password_hash":"$2a$10$...","api_token":"tok_123"}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/api/v1/users", "id")
	if err := (APISecurity{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "api-data-exposure:") {
			found[strings.TrimPrefix(kindOf(f), "api-data-exposure:")] = true
		}
	}
	if !found["password_hash"] || !found["api_token"] {
		t.Fatalf("sensitive-field findings missing: %v", found)
	}
	if found["email"] {
		t.Fatal("email is legitimate client data - must not fire")
	}
}

func TestAPISecurityBFLA(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/api/admin") {
			// THE BUG: answers anonymous with a user list
			_, _ = w.Write([]byte(`{"users":[{"id":1},{"id":2}]}`))
			return
		}
		_, _ = w.Write([]byte(`<html>ok</html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/api/admin/users", "id")
	if err := (APISecurity{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "api-bfla" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("api-bfla finding missing, got %d findings", len(rec.all()))
	}
}

func TestAPISecurityRateLimitAbsent(t *testing.T) {
	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&count, 1)
		if n > 10 && n <= 25 {
			w.WriteHeader(429) // throttle kicks in mid-burst
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/api/v1/items", "id")
	if err := (APISecurity{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "api-no-rate-limit" {
			t.Fatal("throttle answered mid-burst - absence finding must not fire")
		}
	}
}

func TestAPISecurityNoRateLimitAtAll(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/api/v1/items", "id")
	if err := (APISecurity{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "api-no-rate-limit" {
			found = true
		}
	}
	if !found {
		t.Fatalf("api-no-rate-limit finding missing, got %d findings", len(rec.all()))
	}
}
