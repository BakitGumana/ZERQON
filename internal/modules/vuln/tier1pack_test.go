package vuln

// v4 E1: Tier-1 pack tests. Each check's signature is exercised against a
// purpose-built app; all findings flow through the verification pipeline.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func hasKind(rec *recorder, kind string) bool {
	for _, f := range rec.all() {
		if kindOf(f) == kind {
			return true
		}
	}
	return false
}

func TestCRLFInjectionHeaderFolded(t *testing.T) {
	// vulnerable app: the id param reaches a response header unfiltered.
	// The app parses the injected CRLF and emits the second header - the
	// app-level equivalent of a server folding CRLF into the head.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "\r\n") {
			parts := strings.SplitN(id, "\r\n", 2)
			h := strings.TrimSpace(parts[1])
			if i := strings.Index(h, ":"); i > 0 {
				w.Header().Add(h[:i], strings.TrimSpace(h[i+1:]))
			}
		}
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/item", "id")
	if err := (CRLFInjection{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if !hasKind(rec, "crlf-header:id") {
		t.Fatalf("crlf-header finding missing, got %d findings", len(rec.all()))
	}
}

func TestMethodOverrideTranslatedVerb(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "DELETE":
			w.WriteHeader(405) // direct DELETE refused
		case r.Method == "POST" && r.Header.Get("X-HTTP-Method-Override") == "DELETE":
			w.WriteHeader(405) // THE BUG: override translated, then refused identically
		case r.Method == "POST":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("created"))
		default:
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (MethodOverride{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if !hasKind(rec, "method-override") {
		t.Fatalf("method-override finding missing, got %d findings", len(rec.all()))
	}
}

func TestNoSQLPairedOperatorOracle(t *testing.T) {
	// login-style JSON endpoint: {"$ne":""} matches ANY record (200 + user
	// data), {"$ne":"zzz..."} matches nothing (401), benign password wrong
	// (401) - the truthy probe matches "granted" only when operators execute
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		switch {
		case strings.Contains(body, `$ne":""`):
			_, _ = w.Write([]byte(`{"user":"admin","role":"super"}`)) // bypass: matched everything
		case strings.Contains(body, `$gt":""`):
			_, _ = w.Write([]byte(`{"user":"admin","role":"super"}`))
		case strings.Contains(body, "zzz-no-such-value-zq"):
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.AuthEnabled = true
	mc.Shared.SetBrain(&core.TargetModel{Target: ts.URL, Auth: core.AuthModel{LoggedIn: true}})
	seedParam(mc, ts.URL+"/login", "user")
	if err := (NoSQLInjection{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if strings.HasPrefix(kindOf(f), "nosql-operator:") {
			found = true
			if f.Verdict != core.VerdictVulnerable && f.Verdict != core.VerdictSuspected {
				t.Fatalf("nosql verdict = %v, want vulnerable/suspected", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("nosql-operator finding missing, got %d findings", len(rec.all()))
	}
}

func TestStoredXSSSecondOrder(t *testing.T) {
	var stored atomic.Value // the last persisted profile content
	stored.Store("")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/profile/update":
			// accepts the marker from the query OR the body (real apps do both)
			content := r.URL.Query().Get("note") + readAll(r)
			if strings.Contains(content, "zqstored") {
				stored.Store(content) // persisted server-side
			}
			_, _ = w.Write([]byte("saved"))
		case "/":
			// the consumer page renders the STORED content unescaped
			c, _ := stored.Load().(string)
			_, _ = w.Write([]byte("<html>profile: " + c + "</html>"))
		default:
			_, _ = w.Write([]byte("<html>other</html>"))
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Settings.AuthEnabled = true
	mc.Shared.SetBrain(&core.TargetModel{Target: ts.URL, Auth: core.AuthModel{LoggedIn: true}})
	seedParam(mc, ts.URL+"/profile/update?note=x", "note")
	if err := (StoredXSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if !hasKind(rec, "stored-xss") {
		t.Fatalf("stored-xss finding missing, got %d findings", len(rec.all()))
	}
}
