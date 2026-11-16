package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestEvidenceChainsInFindings pins the Slice-5 contract: findings carry
// reasoning-kind evidence (the module's case file) and a confidence-kind
// evidence with the signal breakdown.
func TestEvidenceChainsInFindings(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("record")
		w.WriteHeader(200)
		w.Write([]byte("<html><body><h1>Order detail</h1><p>Order #" + id + " for alice@example.com, total $55.00</p></body></html>"))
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
	var reasoning, confidence int
	for _, e := range got[0].Evidence {
		switch e.Kind {
		case "reasoning":
			reasoning++
			if !strings.Contains(e.Content, "hypothesis") && !strings.Contains(e.Content, "observation") {
				t.Errorf("reasoning evidence should read like a case file: %q", e.Content)
			}
		case "confidence":
			confidence++
			if !strings.Contains(e.Content, "module prior") || !strings.Contains(e.Content, "thresholds") {
				t.Errorf("confidence evidence should carry the breakdown: %q", e.Content)
			}
		}
	}
	if reasoning == 0 {
		t.Error("no reasoning evidence attached to the finding")
	}
	if confidence != 1 {
		t.Errorf("expected exactly 1 confidence breakdown, got %d", confidence)
	}
}

// TestPlaybookModule: a fake WordPress target gets playbook probes, and a
// live wp-json response becomes a finding — while a random-path 200 without
// evidence does not.
func TestPlaybookModule(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-json/wp/v2/users" {
			w.WriteHeader(200)
			w.Write([]byte(`[{"id":1,"name":"admin","slug":"admin"}]`))
			return
		}
		// soft-404: homepage for everything else
		w.WriteHeader(200)
		w.Write([]byte("<html><body><h1>My Blog</h1></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.SetBrain(&core.TargetModel{
		Target: ts.URL,
		Tech:   []core.TechEntry{{Kind: "cms", Name: "WordPress", Evidence: "wp-content"}},
		Checks: []core.PlaybookCheck{
			{Path: "/wp-json/wp/v2/users", Title: "WordPress user enumeration via REST API", Severity: core.SevMedium,
				Why: "the REST API lists usernames", Evidence: []string{"\"slug\""}},
			{Path: "/xmlrpc.php", Title: "WordPress XML-RPC exposed", Severity: core.SevMedium,
				Why: "xmlrpc enables brute force", Evidence: []string{"XML-RPC server accepts POST requests"}},
		},
	})
	if err := (Playbook{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected exactly the wp-json finding (xmlrpc must be soft-404 suppressed), got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Title, "user enumeration") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestPlaybookDerivation: the brain derives checks from detected tech.
func TestPlaybookDerivation(t *testing.T) {
	checks := brain.PlaybookFor([]string{"nginx", "WordPress", "PHP"})
	if len(checks) == 0 {
		t.Fatal("WordPress tech should derive playbook checks")
	}
	paths := map[string]bool{}
	for _, c := range checks {
		paths[c.Path] = true
	}
	if !paths["/wp-json/wp/v2/users"] || !paths["/xmlrpc.php"] {
		t.Errorf("expected wp-json + xmlrpc checks, got %v", paths)
	}
	if got := brain.PlaybookFor([]string{"nginx", "jQuery"}); len(got) != 0 {
		t.Errorf("no playbook expected for a plain stack, got %v", got)
	}
}
