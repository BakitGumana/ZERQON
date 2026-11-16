package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// idorProfile attaches a brain profile with object-id parameters so the
// module uses the semantic classifier path.
func idorProfile(mc *core.ModuleContext, tsURL, param string) {
	mc.Shared.SetBrain(&core.TargetModel{
		Target: tsURL,
		Params: []core.ParamSem{{URL: tsURL + "/", Name: param, In: "query", Role: core.RoleObjectID, Prior: 0.75, Why: "test"}},
	})
}

// TestIDORFindsObjectSwitch: ids 1 and 2 return the same page template with
// different object data — the classifier-selected param must produce a
// finding the old name-regex would have missed (param named "record").
func TestIDORFindsObjectSwitch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("record")
		w.WriteHeader(200)
		fmt.Fprintf(w, "<html><body><h1>Order detail</h1><p>Order #%s for alice@example.com, total $55.00</p></body></html>", id)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "record")
	idorProfile(mc, ts.URL, "record")
	if err := (IDOR{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Title, "record") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestIDORIgnoresSoft404Twin: ids returning IDENTICAL bodies (soft-404
// style server) must not produce findings — "same body" proves nothing.
func TestIDORIgnoresSoft404Twin(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body><h1>Not Found</h1><p>Sorry, nothing here</p></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "record")
	idorProfile(mc, ts.URL, "record")
	if err := (IDOR{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("identical-body ids must not be findings, got %d", len(got))
	}
}

// TestIDORUnauthDifferential: with authenticated testing, an object served
// IDENTICALLY to an anonymous request must raise the prior (the strong
// confirmation), and the description must say so.
func TestIDORUnauthDifferential(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("record")
		w.WriteHeader(200)
		fmt.Fprintf(w, "<html><body><h1>Order detail</h1><p>Order #%s for bob@example.com, total $19.99</p></body></html>", id)
	}))
	defer ts.Close()

	settings := core.DefaultSettings()
	settings.Target = ts.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sid=secret-session"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	mc.Shared.AddParams(ts.URL+"/", "record")
	idorProfile(mc, ts.URL, "record")
	// mark the session as verified (what httpclient.Authenticate does)
	if b := mc.Shared.Brain(); b != nil {
		b.Auth.LoggedIn = true
		b.Auth.AuthTested = true
	}

	if err := (IDOR{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if got[0].Confidence <= 0.6 {
		t.Errorf("anonymous-identical object should carry a high prior, confidence %.2f", got[0].Confidence)
	}
	if !strings.Contains(got[0].Description, "without credentials") {
		t.Errorf("description must state the anonymous confirmation: %q", got[0].Description)
	}
}

// TestIDORNameFallbackWithoutBrain: no brain profile (tests/legacy) — the
// old name-regex path still works.
func TestIDORNameFallbackWithoutBrain(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("user_id")
		w.WriteHeader(200)
		fmt.Fprintf(w, "<html><body><h1>Profile</h1><p>User %s: alice@example.com</p></body></html>", id)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "user_id")
	if err := (IDOR{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("fallback path should still find the id switch, got %d", len(got))
	}
}
