package web

// G1.2 route tests over the memory traffic store: the cross-task listing
// with method/url/task filters and the body detail route (including the
// 404 path).

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// v2GetBody performs a GET and returns the status plus the raw body.
func v2GetBody(t *testing.T, srv *Server, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}

func seedTraffic(t *testing.T, srv *Server) {
	t.Helper()
	st := traffic.NewMemoryStore()
	mustPut := func(id, task, method, url string, status int, req, resp string) {
		rec := &traffic.Record{ID: id, TaskID: task, Method: method, URL: url, Status: status}
		if err := st.Put(context.Background(), rec, []byte(req), []byte(resp)); err != nil {
			t.Fatal(err)
		}
	}
	mustPut("t1", "task-a", "GET", "https://a.example/login", 200, "GET /login HTTP/1.1", "HTTP/1.1 200 OK")
	mustPut("t2", "task-a", "POST", "https://a.example/api/search", 500, "POST /api/search HTTP/1.1", "HTTP/1.1 500 Err")
	mustPut("t3", "task-b", "GET", "https://b.example/admin", 403, "GET /admin HTTP/1.1", "HTTP/1.1 403 Denied")
	if srv.V2 == nil {
		srv.V2 = &V2Deps{}
	}
	srv.V2.Traffic = st
}

func TestV2TrafficQueryFilters(t *testing.T) {
	srv, _, _, _ := newV2Server(t)
	seedTraffic(t, srv)

	// all rows, newest first (t3 was put last)
	var rows []traffic.Record
	if code := v2List(t, srv, "/api/v2/traffic", &rows); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if len(rows) != 3 || rows[0].ID != "t3" {
		t.Fatalf("rows = %+v", rows)
	}

	// method filter
	if code := v2List(t, srv, "/api/v2/traffic?method=post", &rows); code != http.StatusOK {
		t.Fatalf("method filter = %d", code)
	}
	if len(rows) != 1 || rows[0].ID != "t2" {
		t.Fatalf("method rows = %+v", rows)
	}

	// url substring filter
	if code := v2List(t, srv, "/api/v2/traffic?q=admin", &rows); code != http.StatusOK {
		t.Fatalf("q filter = %d", code)
	}
	if len(rows) != 1 || rows[0].ID != "t3" {
		t.Fatalf("q rows = %+v", rows)
	}

	// task filter
	if code := v2List(t, srv, "/api/v2/traffic?task_id=task-a", &rows); code != http.StatusOK {
		t.Fatalf("task filter = %d", code)
	}
	if len(rows) != 2 {
		t.Fatalf("task rows = %+v", rows)
	}
}

func TestV2TrafficBody(t *testing.T) {
	srv, _, _, _ := newV2Server(t)
	seedTraffic(t, srv)

	var body struct {
		ID            string `json:"id"`
		Request       string `json:"request"`
		Response      string `json:"response"`
		RequestBytes  int    `json:"request_bytes"`
		ResponseBytes int    `json:"response_bytes"`
	}
	code, raw := v2GetBody(t, srv, "/api/v2/traffic/t2/body")
	if code != http.StatusOK {
		t.Fatalf("body = %d (%s)", code, raw)
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body.ID != "t2" || body.RequestBytes != len("POST /api/search HTTP/1.1") || body.Response != "HTTP/1.1 500 Err" {
		t.Fatalf("body = %+v", body)
	}

	// unknown id → 404
	if code, _ := v2GetBody(t, srv, "/api/v2/traffic/missing/body"); code != http.StatusNotFound {
		t.Fatalf("missing body = %d, want 404", code)
	}
}
