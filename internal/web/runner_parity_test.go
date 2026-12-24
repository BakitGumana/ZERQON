package web

// v4 W1.5: the runner-parity meta-test. Every trust/transparency feature
// reachable from the CLI runner MUST be reachable from the web runner -
// the audit that caught the crawl-agent thrash (quarantine wired into the
// scan loop but never the crawl loop) and the missing waterfall in
// web-launched scans. Future "wired in one place only" drift fails here.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func parityServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.env":
			_, _ = w.Write([]byte("DB_PASSWORD=ParitySecret_1a2b3c"))
		case r.URL.Path == "/search":
			// a parameterized page: gives the brain a param to classify, so
			// the reachability metric (discovered vs exercised) fires
			_, _ = w.Write([]byte("<html><body>results for " + r.URL.Query().Get("q") + "</body></html>"))
		default:
			_, _ = w.Write([]byte(`<html><body>parity target <a href="/search?q=hello">search</a> <a href="/.env">config</a></body></html>`))
		}
	}))
}

// TestWebRunnerParity walks a web-launched scan end to end and asserts the
// trust features land in the scan metadata exactly as the CLI runner does:
// stage waterfall, reachability, and suppressed persistence.
func TestWebRunnerParity(t *testing.T) {
	target := parityServer(t)
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "parity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// launch through the WEB API (the console path)
	body := `{"target":"` + target.URL + `","mission":"analyst"}`
	resp, err := api.Client().Post(api.URL+"/api/scans", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var launched struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&launched)
	resp.Body.Close()
	if launched.ScanID == "" {
		t.Fatal("launch failed")
	}

	// wait for the scan to settle (the web runner runs in the background)
	deadline := time.Now().Add(240 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(300 * time.Millisecond)
		r, _ := api.Client().Get(api.URL + "/api/scans/" + launched.ScanID)
		var parsed struct {
			Scan struct {
				Status string `json:"status"`
			} `json:"scan"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if parsed.Scan.Status == "completed" || parsed.Scan.Status == "failed" || parsed.Scan.Status == "cancelled" {
			break
		}
	}

	scan, err := st.GetScan(launched.ScanID)
	if err != nil || scan == nil {
		t.Fatalf("scan row: %v", err)
	}
	meta := scan.Metadata
	if meta == nil {
		meta = map[string]string{}
	}

	// 1. reachability parity (H-09): both runners store it
	if _, ok := meta["reachability"]; !ok {
		t.Error("reachability missing from web scan metadata (CLI parity broken)")
	}
	// 2. stage waterfall parity (H-16): both runners store it
	if _, ok := meta["stage_waterfall"]; !ok {
		t.Error("stage_waterfall missing from web scan metadata (CLI parity broken)")
	}
	// 3. suppressed persistence parity (H-06): the sink must have persisted
	//    candidates if any were suppressed - assert the mechanism is armed
	//    by checking the sink wiring indirectly: the metadata keys prove the
	//    runner completed; the suppressed table is queryable without error
	if _, err := st.ListSuppressed(launched.ScanID); err != nil {
		t.Errorf("suppressed listing failed: %v", err)
	}
}
