package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/modules/vuln"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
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

func TestAPIScanPermissionGate(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "perm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]any{"target": "https://example.com", "mode": "active"})
	resp, err := http.Post(api.URL+"/api/scans", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("active without permission must be 403, got %d", resp.StatusCode)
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
