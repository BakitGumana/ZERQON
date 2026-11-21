package web

// Download regression (Session 6): the report/bounty exports are plain
// <a href download> links in the console, and anchor clicks cannot carry
// the X-Zerqon-Token header — the server therefore also accepts the token
// via the zerqon_token query param. Without it every download button 403s
// and the browser reports "file wasn't available on site".

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func tokenTestServer(t *testing.T, token string) (*httptest.Server, *storage.Store) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "tok.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := NewWithToken(st, "", token)
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return api, st
}

func TestDownloadsWorkWithTokenInQuery(t *testing.T) {
	api, st := tokenTestServer(t, "per-launch-secret")
	res := &core.ScanResult{ID: "dl-scan", Target: "https://demo.test", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "dl-f1", ScanID: "dl-scan", Title: "Exposed /.env", Severity: core.SevCritical,
		Verdict: core.VerdictVulnerable, Confidence: 0.8, Module: "exposed_files",
		Fingerprint: "dl-f1", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	// no token anywhere: 403 — this is the browser's "file wasn't available"
	noTok, err := http.Get(api.URL + "/api/scans/dl-scan/report?format=json")
	if err != nil {
		t.Fatal(err)
	}
	noTok.Body.Close()
	if noTok.StatusCode != http.StatusForbidden {
		t.Errorf("missing token: %d, want 403", noTok.StatusCode)
	}

	// header token (what every fetch() call does): 200
	req, _ := http.NewRequest("GET", api.URL+"/api/scans/dl-scan/report?format=json", nil)
	req.Header.Set("X-Zerqon-Token", "per-launch-secret")
	withHdr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	withHdr.Body.Close()
	if withHdr.StatusCode != 200 {
		t.Errorf("header token: %d, want 200", withHdr.StatusCode)
	}

	// query token (what an <a href download> click sends): 200 — the fix
	for _, format := range []string{"md", "html", "json"} {
		req, _ := http.NewRequest("GET", api.URL+"/api/scans/dl-scan/report?format="+format+"&zerqon_token=per-launch-secret", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Errorf("query token format=%s: %d, want 200", format, resp.StatusCode)
		}
		cd := resp.Header.Get("Content-Disposition")
		if !strings.Contains(cd, "attachment") {
			t.Errorf("format=%s: Content-Disposition %q", format, cd)
		}
		resp.Body.Close()
	}

	// the same for the bounty export
	req2, _ := http.NewRequest("GET", api.URL+"/api/scans/dl-scan/bounty?zerqon_token=per-launch-secret", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != 200 {
		t.Errorf("bounty via query token: %d, want 200", resp2.StatusCode)
	}
	resp2.Body.Close()

	// a WRONG query token still 403s
	req3, _ := http.NewRequest("GET", api.URL+"/api/scans/dl-scan/report?format=md&zerqon_token=wrong", nil)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Errorf("wrong token: %d, want 403", resp3.StatusCode)
	}
}
