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

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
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

func TestReplayOutOfScope(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "replay2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	scanID := newScanForReplay(t, srv, st, "https://real-target.example")

	body, _ := json.Marshal(map[string]any{
		"scan_id": scanID, "method": "GET", "url": "https://evil.example/steal",
	})
	req := httptest.NewRequest("POST", "/api/replay", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("out-of-scope replay must be rejected, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "scope") {
		t.Errorf("error should mention scope: %s", rec.Body.String())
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
