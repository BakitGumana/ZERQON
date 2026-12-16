package web

// The entity dump endpoint: paginates a live (httptest) data API, writes
// JSON + CSV per table inside a zip with a manifest, and validates the
// caps and error paths.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDumpDataEndpoint(t *testing.T) {
	// The fake data API: /entities/<Name> returns records; ?limit/&skip page.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/entities/") {
			http.NotFound(w, r)
			return
		}
		for _, kv := range strings.Split(r.URL.RawQuery, "&") {
			_ = kv // pagination params (limit/skip) are accepted but the fake
			// always returns the same small set: the test asserts the dump
			// loop handles a short page correctly.
		}
		entity := strings.TrimPrefix(r.URL.Path, "/api/apps/app1/entities/")
		var rows []map[string]any
		if entity == "Student" {
			rows = []map[string]any{
				{"id": "s1", "name": "Alice", "email": "a@x.example", "tags": []string{"a", "b"}},
				{"id": "s2", "name": "Bob", "email": "b@x.example"},
			}
		} else if entity == "Event" {
			rows = []map[string]any{{"id": "e1", "title": "Orientation"}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer api.Close()

	srv := New(nil, "")
	body := `{"base_url":"` + api.URL + `","app_id":"app1","entities":["Student","Event","NoSuch"]}`
	req := httptest.NewRequest("POST", "/api/v2/tasks/t1/dump-data", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dump = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("content-type = %s", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("content-disposition = %s", cd)
	}

	// Open the zip and verify the tables + manifest.
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(rc)
		rc.Close()
		files[f.Name] = buf.Bytes()
	}
	for _, want := range []string{"Student.json", "Student.csv", "Event.json", "Event.csv", "manifest.json"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("zip missing %s (has %v)", want, fileNames(files))
		}
	}
	if strings.Contains(string(files["Student.json"]), "NoSuch") {
		t.Fatal("the empty entity leaked into the dump")
	}
	manifest := files["manifest.json"]
	if !strings.Contains(string(manifest), `"total_records": 3`) || !strings.Contains(string(manifest), `"records": 1`) {
		t.Fatalf("manifest: %s", manifest)
	}
	// CSV: header + rows.
	if csv := string(files["Student.csv"]); !strings.Contains(csv, "Alice") || !strings.Contains(csv, "Bob") {
		t.Fatalf("student csv: %s", csv)
	}
}

func TestDumpDataCaps(t *testing.T) {
	srv := New(nil, "")

	// No entities: 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v2/tasks/t1/dump-data",
		strings.NewReader(`{"base_url":"https://x.example"}`))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no entities = %d, want 400", rec.Code)
	}

	// Over the entity cap: 400.
	var names []string
	for i := 0; i < 25; i++ {
		names = append(names, `"E`+strings.Repeat("x", i)+`"`)
	}
	entities := `[` + strings.Join(names, ",") + `]`
	req2 := httptest.NewRequest("POST", "/api/v2/tasks/t1/dump-data",
		strings.NewReader(`{"base_url":"https://x.example","entities":`+entities+`}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("over-cap = %d, want 400", rec2.Code)
	}
}

func fileNames(files map[string][]byte) []string {
	var out []string
	for k := range files {
		out = append(out, k)
	}
	return out
}
