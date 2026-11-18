package web

// Analyst→pentester handoff tests (Session 7): the endpoint validates the
// parent, resolves the focus manifest from the parent's OWN findings, and
// launches a pentester child run carrying the lineage. The engine-side
// inheritance (child skips re-profiling) is covered by the core test.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func seedAnalystRun(t *testing.T, apiURL string, st interface {
	CreateScan(*core.ScanResult) error
	AddFinding(*core.Finding) error
}) string {
	t.Helper()
	res := &core.ScanResult{ID: "parent-1", Target: "https://lms.example", Mode: "safe", Mission: "analyst", Status: "completed", WorkspaceID: "default"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "hf1", ScanID: "parent-1", Title: "SQL injection — /students", Module: "injection",
		Severity: core.SevCritical, Verdict: core.VerdictVulnerable, Confidence: 0.92,
		Fingerprint: "fp-sqli", Asset: "https://lms.example/students?id=1", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "hf2", ScanID: "parent-1", Title: "Missing CSP", Module: "headers",
		Severity: core.SevLow, Verdict: core.VerdictVulnerable, Confidence: 0.95,
		Fingerprint: "fp-csp", Asset: "https://lms.example", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	_ = apiURL
	return "parent-1"
}

func TestHandoffLaunchesChildRun(t *testing.T) {
	api, st := wsTestServer(t)
	parentID := seedAnalystRun(t, api.URL, st)

	resp, out := doJSON(t, "POST", api.URL+"/api/handoff", map[string]any{
		"parent_scan_id": parentID,
		"fingerprints":   []string{"fp-sqli"},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("handoff: %d — %s", resp.StatusCode, readRespBody(out))
	}
	childID, _ := out["scan_id"].(string)
	if childID == "" {
		t.Fatal("no child scan id")
	}
	row, _ := st.GetScan(childID)
	if row == nil {
		t.Fatal("child scan row missing")
	}
	if row.Mission != "pentester" {
		t.Errorf("child mission: %q, want pentester", row.Mission)
	}
	if row.Mode != "active" {
		t.Errorf("child ladder: %q, want active", row.Mode)
	}
	if row.ParentScanID != parentID {
		t.Errorf("child lineage: %q, want %q", row.ParentScanID, parentID)
	}
	if row.WorkspaceID != "default" {
		t.Errorf("child workspace: %q, want the parent's", row.WorkspaceID)
	}
}

func TestHandoffValidations(t *testing.T) {
	api, st := wsTestServer(t)
	parentID := seedAnalystRun(t, api.URL, st)

	// unknown parent → 404
	resp, out := doJSON(t, "POST", api.URL+"/api/handoff", map[string]any{
		"parent_scan_id": "nope", "fingerprints": []string{"fp-sqli"},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown parent: %d, want 404", resp.StatusCode)
	}
	_ = out

	// a fingerprint the parent does not own → 400
	resp2, out2 := doJSON(t, "POST", api.URL+"/api/handoff", map[string]any{
		"parent_scan_id": parentID, "fingerprints": []string{"fp-elsewhere"},
	})
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("foreign fingerprint: %d, want 400", resp2.StatusCode)
	}
	if !strings.Contains(readRespBody(out2), "not a finding of the parent") {
		t.Error("foreign-fingerprint message unhelpful")
	}

	// empty selection → 400
	resp3, _ := doJSON(t, "POST", api.URL+"/api/handoff", map[string]any{
		"parent_scan_id": parentID, "fingerprints": []string{},
	})
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty selection: %d, want 400", resp3.StatusCode)
	}
}

func TestHandoffRequiresCompletedParent(t *testing.T) {
	api, st := wsTestServer(t)
	res := &core.ScanResult{ID: "running-1", Target: "https://lms.example", Mode: "safe", Status: "running", WorkspaceID: "default"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	resp, _ := doJSON(t, "POST", api.URL+"/api/handoff", map[string]any{
		"parent_scan_id": "running-1", "fingerprints": []string{"fp-x"},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("running parent: %d, want 409", resp.StatusCode)
	}
}
