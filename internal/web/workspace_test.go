package web

// Session 3 endpoint integration tests: workspace CRUD (3a), notebook
// (3c), monitoring rerun (3d), bounty export (3e), recon/ecosystem
// aggregation (3g/3h).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

func wsTestServer(t *testing.T) (*httptest.Server, *storage.Store) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return api, st
}

func doJSON(t *testing.T, method, url string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestWorkspaceLifecycle(t *testing.T) {
	api, _ := wsTestServer(t)

	// default workspace exists out of the box
	resp, out := doJSON(t, "GET", api.URL+"/api/workspaces", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list workspaces: %d", resp.StatusCode)
	}
	list, _ := out["__noop"] // list is an array; decode again below
	_ = list
	// re-decode as array
	// (doJSON returns a map for objects; fetch fresh for the array)
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var wss []storage.Workspace
	if err := json.NewDecoder(rr.Body).Decode(&wss); err != nil {
		t.Fatal(err)
	}
	rr.Body.Close()
	foundDefault := false
	for _, ws := range wss {
		if ws.ID == storage.DefaultWorkspaceID {
			foundDefault = true
		}
	}
	if !foundDefault {
		t.Fatalf("default workspace missing: %+v", wss)
	}

	// create
	resp, out = doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{
		"name":          "Acme program",
		"scope_doc":     "*.acme.com + api.acme.com",
		"asset_context": "fintech LMS holding 40,000 student PII records",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create workspace: %d %v", resp.StatusCode, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("workspace id missing")
	}

	// update (asset-value editor)
	resp, out = doJSON(t, "PUT", api.URL+"/api/workspaces/"+id, map[string]string{
		"name":          "Acme program",
		"scope_doc":     "*.acme.com",
		"asset_context": "LMS holding 40,000 student PII records",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("update workspace: %d", resp.StatusCode)
	}

	// delete protection for the default
	resp, _ = doJSON(t, "DELETE", api.URL+"/api/workspaces/"+storage.DefaultWorkspaceID, nil)
	if resp.StatusCode != 400 {
		t.Fatalf("default delete must be refused, got %d", resp.StatusCode)
	}

	// cleanup works
	resp, _ = doJSON(t, "DELETE", api.URL+"/api/workspaces/"+id, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete workspace: %d", resp.StatusCode)
	}
}

func TestWorkspaceScanAssignmentAndRecon(t *testing.T) {
	api, st := wsTestServer(t)

	// workspace
	resp, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{
		"name": "Monitoring", "asset_context": "payment platform",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	wsID, _ := out["id"].(string)

	// a completed scan assigned to the workspace, with assets + a third-party intel profile
	res := &core.ScanResult{ID: "scan-ws-1", Target: "https://t.example", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddAsset("scan-ws-1", core.Asset{Value: "https://t.example/admin", AssetType: "endpoint", Source: "crawl"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProfile("scan-ws-1", &core.TargetModel{
		AssetContext: "payment platform",
		Intel:        []core.IntelEntry{{Kind: "third-party", Value: "https://cdn.thirdparty.test/analytics.js"}},
	}); err != nil {
		t.Fatal(err)
	}

	// scans endpoint filters by workspace
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/scans", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var scans []storage.ScanRow
	if err := json.NewDecoder(rr.Body).Decode(&scans); err != nil {
		t.Fatal(err)
	}
	rr.Body.Close()
	if len(scans) != 1 || scans[0].ID != "scan-ws-1" || scans[0].WorkspaceID != wsID {
		t.Fatalf("workspace scans wrong: %+v", scans)
	}

	// recon aggregation + ecosystem inventory
	req, _ = http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/recon", nil)
	rr, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var reconOut struct {
		Recon     []storage.ReconRow `json:"recon"`
		Ecosystem []struct {
			Host    string   `json:"host"`
			Scripts []string `json:"scripts"`
		} `json:"ecosystem"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&reconOut); err != nil {
		t.Fatal(err)
	}
	rr.Body.Close()
	if len(reconOut.Recon) != 1 || reconOut.Recon[0].Value != "https://t.example/admin" {
		t.Fatalf("recon aggregation wrong: %+v", reconOut.Recon)
	}
	if len(reconOut.Ecosystem) != 1 || reconOut.Ecosystem[0].Host != "cdn.thirdparty.test" {
		t.Fatalf("ecosystem inventory wrong: %+v", reconOut.Ecosystem)
	}
}

func TestScanNotesAndBounty(t *testing.T) {
	api, st := wsTestServer(t)

	res := &core.ScanResult{ID: "scan-note-1", Target: "https://t.example", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f1", ScanID: "scan-note-1", Title: "Open /.env", Severity: core.SevCritical,
		Verdict: core.VerdictVulnerable, Confidence: 0.8, Module: "exposed_files",
		Fingerprint: "fp-env-1", Description: "Secrets exposed.",
	}); err != nil {
		t.Fatal(err)
	}

	// add a per-finding note
	resp, out := doJSON(t, "POST", api.URL+"/api/scans/scan-note-1/notes", map[string]string{
		"body": "confirmed with curl, rotating keys", "fingerprint": "fp-env-1",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("add note: %d", resp.StatusCode)
	}
	noteID, _ := out["id"].(string)
	if noteID == "" {
		t.Fatal("note id missing")
	}

	// notes list
	req, _ := http.NewRequest("GET", api.URL+"/api/scans/scan-note-1/notes", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var notes []storage.Note
	if err := json.NewDecoder(rr.Body).Decode(&notes); err != nil {
		t.Fatal(err)
	}
	rr.Body.Close()
	if len(notes) != 1 || notes[0].Fingerprint != "fp-env-1" {
		t.Fatalf("notes wrong: %+v", notes)
	}

	// bounty export renders impact-first markdown
	req, _ = http.NewRequest("GET", api.URL+"/api/scans/scan-note-1/bounty", nil)
	rr, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	if rr.StatusCode != 200 {
		t.Fatalf("bounty: %d", rr.StatusCode)
	}
	buf := new(bytes.Buffer)
	if _, err := buf.ReadFrom(rr.Body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "# Vulnerability submission") || !strings.Contains(buf.String(), "confirmed with curl") {
		t.Fatalf("bounty content wrong:\n%s", buf.String())
	}

	// delete the note
	resp, _ = doJSON(t, "DELETE", api.URL+"/api/notes/"+noteID, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete note: %d", resp.StatusCode)
	}
}

func TestScanDeletion(t *testing.T) {
	api, st := wsTestServer(t)

	res := &core.ScanResult{ID: "scan-del-1", Target: "https://t.example", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "fdel", ScanID: "scan-del-1", Title: "Old issue", Severity: core.SevLow,
		Verdict: core.VerdictVulnerable, Confidence: 0.8, Module: "headers", Fingerprint: "fp-del",
		Evidence: []core.Evidence{{Kind: "request", Content: "GET / HTTP/1.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.AddAsset("scan-del-1", core.Asset{Value: "https://t.example/", AssetType: "endpoint", Source: "crawl"})

	// FK enforcement is ON: children must be cleaned by DeleteScan
	resp, _ := doJSON(t, "DELETE", api.URL+"/api/scans/scan-del-1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete scan: %d", resp.StatusCode)
	}
	if scan, _ := st.GetScan("scan-del-1"); scan != nil {
		t.Fatal("scan row survived deletion")
	}
	if fs, _ := st.ListFindings("scan-del-1"); len(fs) != 0 {
		t.Fatalf("findings survived deletion: %d", len(fs))
	}

	// deleting a missing scan → 404
	resp, _ = doJSON(t, "DELETE", api.URL+"/api/scans/scan-del-1", nil)
	if resp.StatusCode != 404 {
		t.Fatalf("second delete must 404, got %d", resp.StatusCode)
	}
}

func TestWorkspaceRerun(t *testing.T) {
	api, st := wsTestServer(t)

	resp, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Monitor me"})
	if resp.StatusCode != 201 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	wsID, _ := out["id"].(string)

	// baseline scan (safe mode needs no permission)
	base := &core.ScanResult{ID: "base-1", Target: "https://rerun-target.test", Mode: "safe", Status: "completed", WorkspaceID: wsID}
	if err := st.CreateScan(base); err != nil {
		t.Fatal(err)
	}

	// rerun starts a scan (safe: no permission needed) with compare_to
	resp, out = doJSON(t, "POST", api.URL+"/api/workspaces/"+wsID+"/rerun", map[string]any{"permission": true})
	if resp.StatusCode != 202 {
		t.Fatalf("rerun: %d %v", resp.StatusCode, out)
	}
	newID, _ := out["scan_id"].(string)
	compareTo, _ := out["compare_to"].(string)
	if newID == "" || compareTo != "base-1" {
		t.Fatalf("rerun response wrong: %v", out)
	}
	// stop it (the engine may still be probing)
	_, _ = doJSON(t, "POST", api.URL+"/api/scans/"+newID+"/stop", map[string]bool{})

	// empty workspace → 409
	resp2, out2 := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Empty"})
	if resp2.StatusCode != 201 {
		t.Fatalf("create2: %d", resp2.StatusCode)
	}
	emptyID, _ := out2["id"].(string)
	resp, out = doJSON(t, "POST", api.URL+"/api/workspaces/"+emptyID+"/rerun", map[string]any{})
	if resp.StatusCode != 409 {
		t.Fatalf("empty rerun must 409, got %d %v", resp.StatusCode, out)
	}
}
