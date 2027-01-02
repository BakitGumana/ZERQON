package web

// The v2 engine API contract, tested with injected memory stores so it runs
// hermetically; production wiring supplies the PostgreSQL-backed stores.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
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
	// traffic - then read it all back through the API.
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
	// Trace search is the same substring index the workers use.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/traces?q=200", nil)
	if hits, _ := out["traces"].([]any); res.StatusCode != http.StatusOK || len(hits) != 1 {
		t.Fatalf("trace search = %d %v", res.StatusCode, out)
	}
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/traces?q=no-such-thing", nil)
	if hits, _ := out["traces"].([]any); res.StatusCode != http.StatusOK || len(hits) != 0 {
		t.Fatalf("trace search miss = %d %v", res.StatusCode, out)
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

// TestV2TaskDeleteOverAPI pins the Clear-task button's contract: the engine
// task and everything scoped to it disappear, the finished run-job record is
// dropped, and the relational scan row that shares the id goes too. An
// ACTIVE run refuses (409) instead of deleting under a live worker.
func TestV2TaskDeleteOverAPI(t *testing.T) {
	ctx := context.Background()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2-delete.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, gs, _, _ := newV2Server(t)
	srv.Store = st

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": "https://example.com", "goal": "prove it", "mode": "safe"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)

	// Engine activity + a relational scan row with the same id (the
	// campaign's findings land there).
	if err := gs.SetStatus(ctx, id, core.TaskRunning, ""); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddGoal(ctx, &core.Goal{TaskID: id, Title: "map the surface"}); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.RecordFact(ctx, id, "", "observed", "nginx detected", "worker-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScan(&core.ScanResult{ID: id, Target: "https://example.com", Mode: "v2", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{ID: "f1", ScanID: id, Title: "exposure", Module: "scraper_exposure"}); err != nil {
		t.Fatal(err)
	}

	// A finished run job is cleared along with the task; an active one blocks.
	jobs := srv.v2RunState()
	srv.analysisMu.Lock()
	jobs[id] = &v2RunJob{TaskID: id, State: "done"}
	srv.analysisMu.Unlock()

	res, out = v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete = %d (%v)", res.StatusCode, out)
	}
	srv.analysisMu.Lock()
	_, jobLeft := jobs[id]
	srv.analysisMu.Unlock()
	if jobLeft {
		t.Fatal("finished run-job record survived the clear")
	}
	if _, err := gs.Task(ctx, id); !errors.Is(err, graph.ErrNotFound) {
		t.Fatalf("task after delete: %v, want ErrNotFound", err)
	}
	if tasks, _ := gs.Store().ListTasks(ctx, 10); len(tasks) != 0 {
		t.Fatalf("tasks after delete = %d", len(tasks))
	}
	if scan, _ := st.GetScan(id); scan != nil {
		t.Fatalf("scan row survived the clear: %+v", scan)
	}
	if finds, _ := st.ListFindings(id); len(finds) != 0 {
		t.Fatalf("findings survived the clear: %d", len(finds))
	}
	res, _ = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/overview", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("overview after delete = %d, want 404", res.StatusCode)
	}

	// An active run must not be deleted under a live worker.
	res, out2 := v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": "https://example.com"})
	id2, _ := out2["id"].(string)
	srv.analysisMu.Lock()
	jobs[id2] = &v2RunJob{TaskID: id2, State: "running"}
	srv.analysisMu.Unlock()
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id2, nil)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("delete while running = %d, want 409", res.StatusCode)
	}
	if _, err := gs.Task(ctx, id2); err != nil {
		t.Fatalf("active task was deleted: %v", err)
	}

	// Unknown id → 404, not a silent 200.
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/00000000-0000-0000-0000-000000000000", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("delete unknown = %d, want 404", res.StatusCode)
	}
}

// A failed delete leaves the task in place, so deleting again finishes the job.
func TestV2DeleteTaskCanBeRetried(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "z.db")
	open := func() *storage.Store {
		st, err := storage.OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	const id = "11111111-1111-1111-1111-111111111111"
	if err := gs.CreateTask(ctx, &core.Task{ID: id, Target: "https://t.example", Goal: "o"}); err != nil {
		t.Fatal(err)
	}
	srv.Store = open()
	if err := srv.Store.CreateScan(&core.ScanResult{ID: id, Target: "https://t.example", Mode: "v2", Status: "done"}); err != nil {
		t.Fatal(err)
	}
	_ = srv.Store.Close() // the database goes away
	if res, _ := v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id, nil); res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("delete with the store down = %d, want 500", res.StatusCode)
	}
	srv.Store = open()
	if res, _ := v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("second delete = %d, want 200", res.StatusCode)
	}
	if _, err := gs.Task(ctx, id); !errors.Is(err, graph.ErrNotFound) {
		t.Fatalf("task still there: %v", err)
	}
	if scans, err := srv.Store.ListScans(10); err != nil || len(scans) != 0 {
		t.Fatalf("scan row left behind: %d, err=%v", len(scans), err)
	}
}

// TestRunLockFencesAndReleases: the memory-path run lock fences a second
// holder and frees on release.
func TestRunLockFencesAndReleases(t *testing.T) {
	srv := New(nil, "")
	ctx := context.Background()
	rel, ok, err := srv.tryLockRun(ctx, "task-x")
	if err != nil || !ok {
		t.Fatalf("first lock: ok=%v err=%v", ok, err)
	}
	if _, ok2, _ := srv.tryLockRun(ctx, "task-x"); ok2 {
		t.Fatal("second holder got the lock while the first held it")
	}
	if _, okOther, _ := srv.tryLockRun(ctx, "task-y"); !okOther {
		t.Fatal("a different task was blocked")
	}
	rel()
	rel2, ok3, _ := srv.tryLockRun(ctx, "task-x")
	if !ok3 {
		t.Fatal("lock not reacquirable after release")
	}
	rel2()
}

// TestV2DeleteRefusedWhileRunLockHeld: a live controller (here simulated by
// holding the run lock) blocks a delete; once it frees, the delete succeeds.
func TestV2DeleteRefusedWhileRunLockHeld(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)
	ctx := context.Background()
	const id = "22222222-2222-2222-2222-222222222222"
	if err := gs.CreateTask(ctx, &core.Task{ID: id, Target: "https://t.example", Goal: "o"}); err != nil {
		t.Fatal(err)
	}
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "z.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv.Store = st
	if err := srv.Store.CreateScan(&core.ScanResult{ID: id, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	rel, ok, err := srv.tryLockRun(ctx, id)
	if err != nil || !ok {
		t.Fatalf("hold lock: ok=%v err=%v", ok, err)
	}
	if res, _ := v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id, nil); res.StatusCode != http.StatusConflict {
		t.Fatalf("delete while a run holds the lock = %d, want 409", res.StatusCode)
	}
	rel()
	if res, _ := v2Request(t, srv, http.MethodDelete, "/api/v2/tasks/"+id, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("delete after the lock freed = %d, want 200", res.StatusCode)
	}
}
