package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// TestCompareScans: two scans sharing fingerprints produce new/resolved
// deltas; identical scans produce empty deltas.
func TestCompareScans(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>shop</html>"))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "cmp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")

	// scan A: one finding (headers)
	settings := core.DefaultSettings()
	scanA := &core.ScanResult{ID: "scan-a", Target: target.URL, Mode: "safe", Status: "completed"}
	st.CreateScan(scanA)
	sinkA := &detection.Sink{Store: st, ScanID: "scan-a"}
	scopeA, _ := core.NewScope(target.URL, false)
	mcA := core.NewModuleContext("headers", &settings, scopeA, &core.EventBus{}, core.NewScanShared(), nil, sinkA, nil)
	_ = mcA.AddFinding(context.Background(), &core.Candidate{
		Title: "CSP missing", Severity: core.SevMedium, Asset: "/", Kind: "missing-header:csp",
		Deterministic: true, Prior: 0.95,
		Payload: &core.Probe{Status: 200},
	})

	// scan B: same finding (resolved) + a new one (idor)
	scanB := &core.ScanResult{ID: "scan-b", Target: target.URL, Mode: "safe", Status: "completed"}
	st.CreateScan(scanB)
	sinkB := &detection.Sink{Store: st, ScanID: "scan-b"}
	mcB := core.NewModuleContext("headers", &settings, scopeA, &core.EventBus{}, core.NewScanShared(), nil, sinkB, nil)
	_ = mcB.AddFinding(context.Background(), &core.Candidate{
		Title: "CSP missing", Severity: core.SevMedium, Asset: "/", Kind: "missing-header:csp",
		Deterministic: true, Prior: 0.95,
		Payload: &core.Probe{Status: 200},
	})
	_ = mcB.AddFinding(context.Background(), &core.Candidate{
		Title: "Possible IDOR — id", Severity: core.SevHigh, Asset: "/item", Kind: "idor:id",
		Deterministic: true, Prior: 0.55,
		Payload:       &core.Probe{Status: 200, Body: "differs"},
	})

	req := httptest.NewRequest("GET", "/api/scans/scan-b/compare?against=scan-a", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		New      []map[string]any `json:"new"`
		Resolved []map[string]any `json:"resolved"`
		Changed  []map[string]any `json:"changed"`
		Summary  string           `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.New) != 1 {
		t.Errorf("expected 1 new finding (idor), got %d", len(out.New))
	}
	if len(out.Resolved) != 0 {
		t.Errorf("csp is in both scans, so nothing should be resolved, got %d", len(out.Resolved))
	}
	if !strings.Contains(out.Summary, "1 new") {
		t.Errorf("summary = %q", out.Summary)
	}
}
