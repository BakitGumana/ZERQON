package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// newScanForReplay persists one completed scan row so replay scope checks
// have a real target to validate against.
func newScanForReplay(t *testing.T, srv *Server, st *storage.Store, target string) string {
	t.Helper()
	res := &core.ScanResult{ID: "replay-test-scan", Target: target, Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	return res.ID
}

func TestReplayInScope(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Probe") == "rmw" {
			fmt.Fprint(w, "<html>probe echoed</html>")
			return
		}
		w.Write([]byte("<html>shop</html>"))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "replay.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	scanID := newScanForReplay(t, srv, st, target.URL)

	body, _ := json.Marshal(map[string]any{
		"scan_id": scanID,
		"method":  "GET",
		"url":     target.URL + "/page",
		"headers": map[string]string{"X-Probe": "rmw"},
	})
	req := httptest.NewRequest("POST", "/api/replay", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != 200 || !strings.Contains(out.Body, "probe echoed") {
		t.Errorf("replay response wrong: status %d body %.60q", out.Status, out.Body)
	}
}

func TestReplayAnyHost(t *testing.T) {
	// the Repeater is unconstrained: a replay may target any host the
	// operator types — here a second server unrelated to the scan's target
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>other host answered</html>")
	}))
	defer other.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "replay2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	scanID := newScanForReplay(t, srv, st, "https://real-target.example")

	body, _ := json.Marshal(map[string]any{
		"scan_id": scanID, "method": "GET", "url": other.URL + "/steal",
	})
	req := httptest.NewRequest("POST", "/api/replay", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("cross-host replay must be allowed, got %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, "other host answered") {
		t.Errorf("cross-host replay should reach the other host, got %.60q", out.Body)
	}
}

func TestReplayMethodWhitelist(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "replay3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	scanID := newScanForReplay(t, srv, st, "https://real-target.example")

	body, _ := json.Marshal(map[string]any{
		"scan_id": scanID, "method": "TRACE", "url": "https://real-target.example/",
	})
	req := httptest.NewRequest("POST", "/api/replay", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("TRACE must be rejected, got %d", rec.Code)
	}
}

func TestReplayMissingScan(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "replay4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")

	body, _ := json.Marshal(map[string]any{
		"scan_id": "nope", "method": "GET", "url": "https://real-target.example/",
	})
	req := httptest.NewRequest("POST", "/api/replay", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown scan must 404, got %d", rec.Code)
	}
}
