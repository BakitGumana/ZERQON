package web

// The v2 engine API contract, tested with injected memory stores so it runs
// hermetically; production wiring supplies the PostgreSQL-backed stores.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func newV2Server(t *testing.T) (*Server, *graph.Service, *evidence.MemoryStore, *traffic.MemoryStore) {
	t.Helper()
	srv := New(nil, "")
	gs := graph.New(graph.NewMemoryStore())
	ev := evidence.NewMemoryStore()
	tf := traffic.NewMemoryStore()
	srv.V2 = &V2Deps{Graph: gs, Evidence: ev, Traffic: tf}
	return srv, gs, ev, tf
}

func v2Request(t *testing.T, srv *Server, method, path string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		out = map[string]any{}
	}
	res.Body.Close()
	return res, out
}

func TestV2TaskLifecycleOverAPI(t *testing.T) {
	ctx := context.Background()
	srv, gs, ev, tf := newV2Server(t)

	// Create a task.
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": "https://example.com", "goal": "prove it", "mode": "safe"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("no task id: %v", out)
	}

	// It appears in the list as queued.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks?limit=10", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list = %d", res.StatusCode)
	}
	tasks, _ := out["tasks"].([]any)
	if len(tasks) != 1 {
		t.Fatalf("tasks = %v", out)
	}

	// Simulate engine activity: status, a goal, a fact, traces, findings,
	// traffic — then read it all back through the API.
	if err := gs.SetStatus(ctx, id, core.TaskRunning, ""); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddGoal(ctx, &core.Goal{TaskID: id, Title: "map the surface"}); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.RecordFact(ctx, id, "", "observed", "nginx detected", "worker-1"); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddTrace(ctx, &core.Trace{TaskID: id, IntentID: "i1", Role: "worker-1", Kind: "tool", Tool: "http", Payload: []byte(`{"summary":"GET / -> 200"}`)}); err != nil {
		t.Fatal(err)
	}
	rec := &traffic.Record{TaskID: id, Method: "GET", URL: "https://example.com/admin", Status: 200}
	if err := tf.Put(ctx, rec, []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\n\r\nADMIN_TOKEN_LEAKED")); err != nil {
		t.Fatal(err)
	}
	fd := &evidence.Finding{
		TaskID: id, Title: "Admin token disclosed", Severity: evidence.SevHigh,
		Verdict: evidence.VerdictVerified, Fingerprint: evidence.Fingerprint("authz", "https://example.com/admin", "Admin token disclosed"),
	}
	fid, _, err := ev.AddFinding(ctx, fd)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.AddEvidence(ctx, &evidence.Evidence{
		TaskID: id, FindingID: fid, TrafficID: rec.ID,
		Quote: "ADMIN_TOKEN_LEAKED", POE: evidence.POEResponseBodyQuote, VerifyStatus: evidence.VerifyVerified,
	}); err != nil {
		t.Fatal(err)
	}

	// Overview carries the counts.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/overview", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d", res.StatusCode)
	}
	counts, _ := out["counts"].(map[string]any)
	if counts == nil || counts["goals"].(float64) != 1 || counts["nodes"].(float64) != 1 {
		t.Fatalf("counts = %v", counts)
	}

	// Traces and traffic read back.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/traces", nil)
	traces, _ := out["traces"].([]any)
	if res.StatusCode != http.StatusOK || len(traces) != 1 {
		t.Fatalf("traces = %d %v", res.StatusCode, out)
	}
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/traffic", nil)
	rows, _ := out["traffic"].([]any)
	if len(rows) != 1 {
		t.Fatalf("traffic = %v", out)
	}

	// Findings with their verdicts.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/findings", nil)
	findings, _ := out["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings = %v", out)
	}
	first, _ := findings[0].(map[string]any)
	if first["verdict"] != string(evidence.VerdictVerified) || first["title"] != "Admin token disclosed" {
		t.Fatalf("finding = %v", first)
	}

	// Events cursor advances.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/events?after=0", nil)
	events, _ := out["events"].([]any)
	if len(events) == 0 {
		t.Fatalf("events = %v", out)
	}
	cursor, _ := out["cursor"].(float64)
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/events?after="+
		strings.TrimSpace(jsonNumber(cursor)), nil)
	events, _ = out["events"].([]any)
	if len(events) != 0 {
		t.Fatalf("events after cursor = %v", out)
	}
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func TestV2UnavailableWithoutDeps(t *testing.T) {
	srv := New(nil, "")
	res, _ := v2Request(t, srv, http.MethodGet, "/api/v2/tasks", nil)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": "https://example.com"})
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("create status = %d, want 503", res.StatusCode)
	}
}
