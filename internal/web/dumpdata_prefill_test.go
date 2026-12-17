package web

// The dump prefill: what the campaign's reconn scrape discovered about the
// task's entity collections, served so the dump dialog starts FILLED and
// the operator edits instead of retyping (the old form hardcoded one
// campaign's test target into the UI defaults).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func mustJSONBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDumpPrefillFromScrapeItems(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "prefill.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-prefill", Target: "https://app.example/", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	// The campaign's reconn scrape under its own id, against the same host.
	if err := st.CreateScrape("scrape-1", "", "https://app.example/", "{}"); err != nil {
		t.Fatal(err)
	}
	// A readable base44-style collection (the walk PROVED it), a gated one
	// later opened by the session, and a config anchor naming the app id.
	if err := st.SaveScrapeItem("scrape-1", "apipath", "/api/apps/000000000000000000000000/entities/Student?limit=1",
		mustJSONBytes(t, map[string]any{"path": "/api/apps/000000000000000000000000/entities/Student?limit=1", "code": 200, "anon": "200-data"})); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem("scrape-1", "apipath", "/api/apps/000000000000000000000000/entities/Event?limit=1",
		mustJSONBytes(t, map[string]any{"path": "/api/apps/000000000000000000000000/entities/Event?limit=1", "code": 401, "anon": "401", "authed": "200-data"})); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem("scrape-1", "apipath", "/wp-json/wp/v2/posts",
		mustJSONBytes(t, map[string]any{"path": "/wp-json/wp/v2/posts", "code": 404, "anon": "404"})); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem("scrape-1", "configleak", "https://app.example/",
		mustJSONBytes(t, map[string]any{"source": "bundle", "key": "appId", "value": "000000000000000000000000", "kind": "appid"})); err != nil {
		t.Fatal(err)
	}

	srv := New(st, "")
	req := httptest.NewRequest("GET", "/api/v2/tasks/task-prefill/dump-prefill", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("prefill = %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Platform string `json:"platform"`
		AppID    string `json:"app_id"`
		Origin   string `json:"origin"`
		Entities []struct {
			Name string `json:"name"`
			Path string `json:"path"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Platform != "base44" {
		t.Fatalf("platform = %q, want base44 (harvested /apps/ + /entities/ paths)", got.Platform)
	}
	if got.AppID != "000000000000000000000000" {
		t.Fatalf("app id = %q, want the config anchor", got.AppID)
	}
	if got.Origin != "https://app.example/" {
		t.Fatalf("origin = %q", got.Origin)
	}
	names := map[string]string{}
	for _, e := range got.Entities {
		names[e.Name] = e.Path
	}
	if names["Student"] != "/api/apps/000000000000000000000000/entities/Student" {
		t.Fatalf("student path = %q (query must be stripped)", names["Student"])
	}
	if _, ok := names["Event"]; !ok {
		t.Fatal("the session-readable collection is missing from the prefill")
	}
	if _, ok := names["posts"]; ok {
		t.Fatal("a 404 path must not appear as a readable entity")
	}
}

func TestDumpPrefillEmptyIsHonest(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "prefill2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-empty", Target: "https://fresh.example/", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "")
	req := httptest.NewRequest("GET", "/api/v2/tasks/task-empty/dump-prefill", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("prefill = %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Origin   string `json:"origin"`
		Entities []any  `json:"entities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Origin != "https://fresh.example/" {
		t.Fatalf("origin = %q", got.Origin)
	}
	if len(got.Entities) != 0 {
		t.Fatalf("entities = %v, want empty (no scrape ran)", got.Entities)
	}
}

func TestDumpPrefillUnknownTask404(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "prefill3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	req := httptest.NewRequest("GET", "/api/v2/tasks/nope/dump-prefill", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("prefill = %d, want 404", rec.Code)
	}
}
