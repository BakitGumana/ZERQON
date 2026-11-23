package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// targetApp is a deliberately weak app the API-driven scan can find issues in.
func targetApp() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "PHP/5.4.45")
		_, _ = w.Write([]byte("<html><body>shop</body></html>"))
	}))
}

// localRegistry keeps the test scan offline (headers/cve only).
func localRegistry() []core.Module {
	return []core.Module{vuln.Headers{}, vuln.CVE{}}
}

func TestAPIScanLifecycle(t *testing.T) {
	target := targetApp()
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	srv.Registry = localRegistry()
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// start a scan via the API
	body, _ := json.Marshal(map[string]any{"target": target.URL, "mode": "safe"})
	resp, err := http.Post(api.URL+"/api/scans", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start scan: status %d", resp.StatusCode)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	if started.ScanID == "" {
		t.Fatal("no scan_id returned")
	}

	// the scan should finish quickly; poll the API for completion
	deadline := time.Now().Add(30 * time.Second)
	var finished bool
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		r, err := http.Get(api.URL + "/api/scans/" + started.ScanID)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Scan struct {
				Status string `json:"status"`
			} `json:"scan"`
		}
		_ = json.NewDecoder(r.Body).Decode(&out)
		r.Body.Close()
		if out.Scan.Status == "completed" || out.Scan.Status == "failed" {
			finished = out.Scan.Status == "completed"
			break
		}
	}
	if !finished {
		t.Fatal("scan did not complete in time")
	}

	// findings endpoint returns valid JSON
	r, err := http.Get(api.URL + "/api/scans/" + started.ScanID + "/findings")
	if err != nil {
		t.Fatal(err)
	}
	var findings []map[string]any
	if err := json.NewDecoder(r.Body).Decode(&findings); err != nil {
		t.Fatalf("findings decode: %v", err)
	}
	r.Body.Close()
	if len(findings) == 0 {
		t.Fatal("expected at least one finding (missing headers)")
	}

	// scans list includes it
	r, err = http.Get(api.URL + "/api/scans")
	if err != nil {
		t.Fatal(err)
	}
	var scans []map[string]any
	_ = json.NewDecoder(r.Body).Decode(&scans)
	r.Body.Close()
	if len(scans) == 0 {
		t.Fatal("scans list empty")
	}

	// scan row has a real started_at and a request count
	r, err = http.Get(api.URL + "/api/scans/" + started.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	var detail struct {
		Scan struct {
			StartedAt string  `json:"started_at"`
			Requests  int64   `json:"requests"`
			Duration  float64 `json:"duration_seconds"`
		} `json:"scan"`
	}
	_ = json.NewDecoder(r.Body).Decode(&detail)
	r.Body.Close()
	if detail.Scan.StartedAt == "" {
		t.Fatal("started_at not persisted")
	}
	if detail.Scan.Requests == 0 {
		t.Fatal("requests not counted")
	}

	// stats endpoint reflects the same numbers
	r, err = http.Get(api.URL + "/api/stats?scan_id=" + started.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	var stats struct {
		ScanID   string         `json:"scan_id"`
		Requests int64          `json:"requests"`
		Findings int            `json:"findings"`
		Counts   map[string]int `json:"counts"`
		Risk     int            `json:"risk_score"`
	}
	_ = json.NewDecoder(r.Body).Decode(&stats)
	r.Body.Close()
	if stats.ScanID != started.ScanID || stats.Requests != detail.Scan.Requests || stats.Findings == 0 {
		t.Fatalf("stats mismatch: %+v (requests=%d)", stats, detail.Scan.Requests)
	}
	if stats.Risk <= 0 {
		t.Fatalf("risk score should be positive, got %d (counts %v)", stats.Risk, stats.Counts)
	}
}

func TestAPIScanStartsActiveWithoutConfirmation(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "perm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// active mode starts with no permission flag, no confirm phrase —
	// launching the scan IS the operator's decision
	body, _ := json.Marshal(map[string]any{"target": "https://example.com", "mode": "active"})
	resp, err := http.Post(api.URL+"/api/scans", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("active mode must start unconditionally, got %d", resp.StatusCode)
	}
}

func TestAPITriage(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "triage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]string{"fingerprint": "abc", "status": "false_positive", "note": "test"})
	resp, err := http.Post(api.URL+"/api/triage", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("triage: status %d", resp.StatusCode)
	}
	status, err := st.TriageStatus("abc")
	if err != nil || status != "false_positive" {
		t.Fatalf("triage not persisted: %q %v", status, err)
	}
}

func TestAPIScanStop(t *testing.T) {
	// slow target: the scan would take a while without the stop
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("<html><body>shop</body></html>"))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "stop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	srv.Registry = localRegistry()
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]any{"target": target.URL, "mode": "safe"})
	resp, err := http.Post(api.URL+"/api/scans", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()

	// wait until the scan is actually running, then stop it
	deadline := time.Now().Add(5 * time.Second)
	var stopResp *http.Response
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, err := http.Post(api.URL+"/api/scans/"+started.ScanID+"/stop", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode == http.StatusAccepted {
			stopResp = r
			break
		}
		r.Body.Close()
	}
	if stopResp == nil {
		t.Fatal("stop never accepted; scan may not have registered as running")
	}
	stopResp.Body.Close()

	// the scan must finish as cancelled shortly after
	deadline = time.Now().Add(10 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		time.Sleep(150 * time.Millisecond)
		r, err := http.Get(api.URL + "/api/scans/" + started.ScanID)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Scan struct {
				Status string `json:"status"`
			} `json:"scan"`
		}
		_ = json.NewDecoder(r.Body).Decode(&out)
		r.Body.Close()
		if s := out.Scan.Status; s != "running" {
			got = s
			break
		}
	}
	if got != "cancelled" {
		t.Fatalf("expected cancelled, got %q", got)
	}

	// stopping a non-running scan is an honest 409
	r2, err := http.Post(api.URL+"/api/scans/"+started.ScanID+"/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusConflict {
		t.Fatalf("stop on finished scan: expected 409, got %d", r2.StatusCode)
	}
}

// TestAPIScanStopOrphaned verifies force-stopping a scan whose process died:
// the DB row says "running" but no engine is registered in this process.
func TestAPIScanStopOrphaned(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("<html><body>shop</body></html>"))
	}))
	defer ts.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "orphan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	srv.Registry = localRegistry()
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// simulate an orphaned scan: DB row says running, no engine registered
	orphan := &core.ScanResult{ID: "orphan-" + fmt.Sprint(time.Now().UnixNano()), Target: ts.URL, Mode: "safe", Status: "running"}
	if err := st.CreateScan(orphan); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(api.URL+"/api/scans/"+orphan.ID+"/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("orphan stop: expected 202, got %d", resp.StatusCode)
	}

	// the row must now be cancelled
	scan, err := st.GetScan(orphan.ID)
	if err != nil || scan == nil {
		t.Fatalf("get scan: %v", err)
	}
	if scan.Status != "cancelled" {
		t.Fatalf("orphaned scan should be cancelled, got %q", scan.Status)
	}
}
