package web

// Session 6: the WORKSPACE-level bounty — one submission covering the
// latest completed scan per distinct target, workspace notes, and the
// asset context leading.

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func readAll(t *testing.T, rr *http.Response) string {
	t.Helper()
	defer rr.Body.Close()
	b, err := io.ReadAll(rr.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func seedTwoTargets(t *testing.T, apiURL string, st interface {
	CreateScan(*core.ScanResult) error
	AddFinding(*core.Finding) error
}) string {
	resp, out := doJSON(t, "POST", apiURL+"/api/workspaces", map[string]string{
		"name":          "Acme program",
		"asset_context": "40,000 student PII records",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create workspace: %d", resp.StatusCode)
	}
	wsID, _ := out["id"].(string)

	// two targets, one stale scan of the first (must NOT be used)
	stale := &core.ScanResult{ID: "wst-stale", Target: "https://lms.example", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	stale.StartedAt = time.Now().Add(-48 * time.Hour)
	if err := st.CreateScan(stale); err != nil {
		t.Fatal(err)
	}
	fresh := &core.ScanResult{ID: "wst-fresh", Target: "https://lms.example", Mode: "active", Status: "completed", WorkspaceID: wsID}
	if err := st.CreateScan(fresh); err != nil {
		t.Fatal(err)
	}
	other := &core.ScanResult{ID: "wst-other", Target: "https://api.example", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	if err := st.CreateScan(other); err != nil {
		t.Fatal(err)
	}
	// an incomplete scan must be skipped
	running := &core.ScanResult{ID: "wst-running", Target: "https://api.example", Mode: "safe", Status: "running", WorkspaceID: wsID}
	if err := st.CreateScan(running); err != nil {
		t.Fatal(err)
	}

	mustFinding := func(id, scanID, title, module string, sev core.Severity) *core.Finding {
		return &core.Finding{
			ID: id, ScanID: scanID, Title: title, Module: module,
			Severity: sev, Verdict: core.VerdictVulnerable, Confidence: 0.9,
			Fingerprint: id, CreatedAt: time.Now(),
			Description: "bulk extraction of student records",
			Remediation: "enforce authorization server-side",
		}
	}
	if err := st.AddFinding(mustFinding("wf1", "wst-fresh", "SQL injection — /students", "injection", core.SevCritical)); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(mustFinding("wf2", "wst-other", "Anonymous admin access", "auth_matrix", core.SevHigh)); err != nil {
		t.Fatal(err)
	}
	// workspace-level note
	if _, out := doJSON(t, "POST", apiURL+"/api/workspaces/"+wsID+"/notes", map[string]string{"body": "verified manually with the program owner"}); out == nil {
		t.Fatal("note create failed")
	}
	return wsID
}

func TestWorkspaceBountyComposition(t *testing.T) {
	api, st := wsTestServer(t)
	wsID := seedTwoTargets(t, api.URL, st)

	// preview: plain text, inline
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/bounty?preview=1", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, rr)
	if rr.StatusCode != 200 {
		t.Fatalf("preview: %d — %s", rr.StatusCode, body)
	}
	for _, want := range []string{
		"# Vulnerability submission — Acme program (2 targets)",
		"The program holds:** 40,000 student PII records",
		"https://lms.example", "https://api.example",
		"SQL injection — /students", // lead target's chain/findings path
		"Anonymous admin access",
		"## Suggested severity", "**critical**",
		"verified manually with the program owner", // workspace note
		"## Findings summary",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("workspace bounty missing %q\n---\n%s", want, body)
		}
	}
	// the stale scan must not be the data source: its mode was "safe",
	// the fresh one "active" — the summary line must show active for lms
	if !strings.Contains(body, "https://lms.example** (active mode") {
		t.Errorf("stale scan used instead of the latest completed scan:\n%s", body)
	}

	// default: attachment headers
	req2, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/bounty", nil)
	rr2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	if cd := rr2.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("download mode: Content-Disposition %q", cd)
	}
}

func TestWorkspaceBountyNoScans(t *testing.T) {
	api, _ := wsTestServer(t)
	_, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Empty"})
	wsID, _ := out["id"].(string)
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/bounty", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if rr.StatusCode != 409 {
		t.Errorf("no scans: %d, want 409", rr.StatusCode)
	}
}
