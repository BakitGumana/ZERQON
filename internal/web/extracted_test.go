package web

// Session 6: the workspace extracted-information inventory endpoint —
// the loot aggregated across every scan in the workspace, deduped by
// kind+value with the newest scan winning.

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func jsonDecodeBody(rr *http.Response, v any) error {
	defer rr.Body.Close()
	return json.NewDecoder(rr.Body).Decode(v)
}

func TestWorkspaceExtractedAggregatesAcrossScans(t *testing.T) {
	api, st := wsTestServer(t)

	resp, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{
		"name": "LMS", "asset_context": "40,000 student PII records",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create workspace: %d", resp.StatusCode)
	}
	wsID, _ := out["id"].(string)

	// two completed scans: an older one with intel + findings, a newer
	// one that repeats one entry (dedupe must keep the newest source)
	old := &core.ScanResult{ID: "scan-x-old", Target: "https://lms.example", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	old.StartedAt = time.Now().Add(-24 * time.Hour)
	if err := st.CreateScan(old); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProfile("scan-x-old", &core.TargetModel{
		Intel: []core.IntelEntry{
			{Kind: "secret", Value: "AWS key in bundle", File: "/static/app.js"},
			{Kind: "endpoint", Value: "/api/v2/students", File: "/static/app.js"},
			{Kind: "sourcemap", Value: "/static/app.js.map"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	mustFinding := func(id, title, module, asset string) *core.Finding {
		return &core.Finding{
			ID: id, ScanID: "scan-x-old", Title: title, Module: module, Asset: asset,
			Severity: core.SevMedium, Verdict: core.VerdictSuspected, Confidence: 0.7,
			Fingerprint: id, CreatedAt: time.Now().Add(-24 * time.Hour),
		}
	}
	if err := st.AddFinding(mustFinding("f1", "Secret pattern: AWS key", "secrets", "/.env")); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(mustFinding("f2", "Exposed backup directory", "exposed_files", "/backup/")); err != nil {
		t.Fatal(err)
	}

	newSc := &core.ScanResult{ID: "scan-x-new", Target: "https://lms.example", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	if err := st.CreateScan(newSc); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProfile("scan-x-new", &core.TargetModel{
		Intel: []core.IntelEntry{
			// same value as the old scan: dedupe must keep ONE
			{Kind: "endpoint", Value: "/api/v2/students", File: "/static/app2.js"},
			{Kind: "param", Value: "returnUrl", File: "/static/app2.js"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// a scan in ANOTHER workspace must not leak into ours
	other := &core.ScanResult{ID: "scan-x-other", Target: "https://other.example", Mode: "safe", Status: "completed", WorkspaceID: "default"}
	if err := st.CreateScan(other); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProfile("scan-x-other", &core.TargetModel{
		Intel: []core.IntelEntry{{Kind: "secret", Value: "other-workspace secret"}},
	}); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/extracted", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	if rr.StatusCode != 200 {
		t.Fatalf("extracted: %d", rr.StatusCode)
	}
	var out2 struct {
		Entries []struct {
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			File   string `json:"file"`
			ScanID string `json:"scan_id"`
			Target string `json:"target"`
		} `json:"entries"`
		Counts map[string]int `json:"counts"`
		Scans  int            `json:"scans"`
	}
	if err := jsonDecodeBody(rr, &out2); err != nil {
		t.Fatal(err)
	}

	if out2.Scans != 2 {
		t.Errorf("scans = %d, want 2 (only this workspace's scans)", out2.Scans)
	}

	byValue := map[string]string{} // value -> kind
	seenEndpoint := 0
	for _, e := range out2.Entries {
		byValue[e.Value] = e.Kind
		if e.Value == "/api/v2/students" {
			seenEndpoint++
			if e.ScanID != "scan-x-new" {
				t.Errorf("dedupe must keep the NEWEST scan's source, got scan %s", e.ScanID)
			}
			if e.File != "/static/app2.js" {
				t.Errorf("newest file metadata not kept: %q", e.File)
			}
		}
		if e.Target == "https://other.example" {
			t.Errorf("another workspace's scan leaked into the inventory: %+v", e)
		}
	}
	if seenEndpoint != 1 {
		t.Errorf("endpoint must appear exactly once (deduped), got %d", seenEndpoint)
	}
	for value, kind := range map[string]string{
		"AWS key in bundle":               "secret",
		"Secret pattern: AWS key — /.env": "secret",
		"/backup/":                        "exposed-file",
		"/static/app.js.map":              "sourcemap",
		"returnUrl":                       "param",
	} {
		if byValue[value] != kind {
			t.Errorf("entry %q: kind %q, want %q (all values: %v)", value, byValue[value], kind, byValue)
		}
	}
	if out2.Counts["secret"] < 2 {
		t.Errorf("secret count = %d, want >= 2 (bundle secret + finding)", out2.Counts["secret"])
	}
	if out2.Counts["exposed-file"] != 1 {
		t.Errorf("exposed-file count = %d, want 1", out2.Counts["exposed-file"])
	}
}

func TestWorkspaceExtractedEmpty(t *testing.T) {
	api, _ := wsTestServer(t)
	_, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Fresh"})
	wsID, _ := out["id"].(string)

	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/extracted", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	if rr.StatusCode != 200 {
		t.Fatalf("extracted on empty workspace: %d", rr.StatusCode)
	}
	var out2 struct {
		Entries []map[string]any `json:"entries"`
		Counts  map[string]int   `json:"counts"`
	}
	_ = jsonDecodeBody(rr, &out2)
	if len(out2.Entries) != 0 {
		t.Errorf("empty workspace must return no entries, got %d", len(out2.Entries))
	}
}

func TestWorkspaceExtractedMissing404(t *testing.T) {
	api, _ := wsTestServer(t)
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/nope/extracted", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	if rr.StatusCode != 404 {
		t.Errorf("missing workspace: %d, want 404", rr.StatusCode)
	}
}
