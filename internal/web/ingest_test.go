package web

// The extension ingest route: batched exchanges land in the task's traffic
// store, the batch cap is a 400, and a chrome-extension Origin rides the
// token like any other client.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrafficIngestRoute(t *testing.T) {
	srv, _, _, _ := newV2Server(t)
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	post := func(body, origin string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, api.URL+"/api/traffic/ingest", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode, readAll(t, res)
	}

	// A two-exchange batch: one good, one unreplayable.
	status, body := post(`{"task_id":"task-ingest","exchanges":[
		{"method":"GET","url":"https://app.example.com/dashboard","status":200,
		 "response":{"headers":{"Content-Type":"text/html"},"body_base64":"PGRhc2g+"}},
		{"method":"GET","url":"data:text/html,hi"}]}`, "chrome-extension://abcdefg")
	if status != http.StatusOK || !strings.Contains(body, `"imported":1`) || !strings.Contains(body, `"skipped":1`) {
		t.Fatalf("ingest = %d %s", status, body)
	}
	// The record is readable through the normal traffic listing.
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/task-ingest/traffic", nil)
	rowsJSON, _ := json.Marshal(out)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(rowsJSON), "dashboard") {
		t.Fatalf("traffic list = %d %s", res.StatusCode, rowsJSON)
	}

	// Over-cap batch: clean 400.
	status, _ = post(`{"exchanges":[`+strings.Repeat(`{"method":"GET","url":"https://x.example/"},`, 201)+`{"method":"GET","url":"https://x.example/"}]}`, "")
	if status != http.StatusBadRequest {
		t.Fatalf("over-cap batch = %d, want 400", status)
	}

	// An extension origin is accepted (token-less in tests); a website
	// origin is still rejected.
	status, _ = post(`{"exchanges":[{"method":"GET","url":"https://app.example.com/"}]}`, "chrome-extension://abcdefg")
	if status != http.StatusOK {
		t.Fatalf("extension origin = %d, want 200", status)
	}
	status, _ = post(`{"exchanges":[{"method":"GET","url":"https://app.example.com/"}]}`, "https://evil.example")
	if status != http.StatusForbidden {
		t.Fatalf("website origin = %d, want 403", status)
	}
}
