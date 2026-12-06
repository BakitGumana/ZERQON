package orchestrator

// Parity tests for the ten reference project mechanics ZERQON is copying. Phase 1 fills
// the first four and the event-driven test; later phases keep their contract
// recorded here so the implementation cannot quietly drift.

import (
	"bytes"
	"compress/gzip"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// toolRunnerFunc adapts a function to ToolRunner.
type toolRunnerFunc func(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error)

func (f toolRunnerFunc) Execute(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error) {
	return f(ctx, in, call)
}

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type testEnv struct {
	engine *Engine
	store  *graph.MemoryStore
	queue  Queue
	task   *core.Task
}

func newTestEnv(t *testing.T, cfg Config, planner Planner, workers ...Worker) *testEnv {
	t.Helper()
	if cfg.Workers == 0 {
		cfg.Workers = 1
	}
	store := graph.NewMemoryStore()
	svc := graph.New(store)
	q := NewMemoryQueue()
	eng, err := NewWithDeps(cfg, Deps{Graph: svc, Queue: q, Planner: planner, Workers: workers})
	if err != nil {
		t.Fatalf("NewWithDeps: %v", err)
	}
	return &testEnv{
		engine: eng,
		store:  store,
		queue:  q,
		task: &core.Task{
			// The id is set here, not inside Run: Run must never mutate a
			// task the caller may be reading concurrently.
			ID:     graph.NewID(),
			Target: "https://example.com", Goal: "prove the target",
			Mode: "safe", CompanyID: "co-1",
		},
	}
}

func (e *testEnv) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _ = e.engine.Run(ctx, e.task) }()
	select {
	case <-e.engine.done:
	case <-ctx.Done():
		t.Fatal("engine did not finish before the test deadline")
	}
}

func TestPlannerIsSoleIntentSource(t *testing.T) {
	var created atomic.Int32
	var plannerCalls atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		plannerCalls.Add(1)
		if created.Load() == 0 {
			created.Add(1)
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the login form", Priority: 1,
			}}, nil
		}
		if view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 10}, planner, worker)
	env.run(t)

	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("want exactly one intent created by the planner, got %d", len(intents))
	}
	if created.Load() != 1 {
		t.Fatalf("planner created %d intents, want 1", created.Load())
	}
	if plannerCalls.Load() < 2 {
		t.Fatalf("planner was not woken after the intent finished (calls=%d)", plannerCalls.Load())
	}
}

func TestWorkerClaimsOneIntentAndStops(t *testing.T) {
	var adds atomic.Int32
	var acts atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if adds.CompareAndSwap(0, 1) {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "one turn only"}}, nil
		}
		if view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		acts.Add(1)
		return Action{Kind: ActionFinish, Summary: "finished after one claim"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 10}, planner, worker)
	env.run(t)

	if acts.Load() != 1 {
		t.Fatalf("worker acted %d times, want exactly 1", acts.Load())
	}
	intents, _ := env.queue.Pending(context.Background(), env.task.ID)
	if len(intents) != 1 || intents[0].State != core.IntentDone {
		t.Fatalf("intent state = %+v, want done", intents)
	}
}

func TestGraphWriteWakesPlanner(t *testing.T) {
	factSeen := make(chan struct{})
	var adds atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if adds.CompareAndSwap(0, 1) {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "write one fact then stop"}}, nil
		}
		for _, n := range view.Nodes {
			if n.Kind == core.NodeFact && n.Title == "observed" {
				select {
				case <-factSeen:
				default:
					close(factSeen)
				}
				return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
			}
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		switch work.Turn {
		case 0:
			return Action{Kind: ActionWrite, Write: &Write{
				Kind: WriteFact, Title: "observed", Body: "server header present",
			}}, nil
		default:
			select {
			case <-factSeen:
				return Action{Kind: ActionFinish, Summary: "done"}, nil
			case <-ctx.Done():
				return Action{}, ctx.Err()
			}
		}
	})
	env := newTestEnv(t, Config{StagnationLimit: 10}, planner, worker)
	env.run(t)

	select {
	case <-factSeen:
	default:
		t.Fatal("planner was never woken by the worker's graph write")
	}
}

func TestAssetParentAndDedupComputedByProgram(t *testing.T) {
	ctx := context.Background()
	store := graph.NewMemoryStore()
	svc := graph.New(store)
	leaf, created, err := svc.Observe(ctx, "task-1", "co-1", "https://api.example.com/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if !created || leaf.Kind != core.AssetEndpoint {
		t.Fatalf("observe = %+v created=%v", leaf, created)
	}
	again, createdAgain, err := svc.Observe(ctx, "task-1", "co-1", "HTTPS://API.EXAMPLE.COM/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if createdAgain || again.ID != leaf.ID {
		t.Fatalf("program dedup failed: %s vs %s (created=%v)", again.ID, leaf.ID, createdAgain)
	}
	if leaf.ParentID == "" {
		t.Fatal("program did not compute a parent")
	}
	assets, _ := svc.Assets(ctx, "co-1")
	if len(assets) != 4 {
		t.Fatalf("want 4 assets in the chain, got %d", len(assets))
	}
}

func TestEngineIsEventDriven(t *testing.T) {
	var calls atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		calls.Add(1)
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 100}, planner, worker)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	waitFor(t, func() bool { return calls.Load() >= 1 })
	time.Sleep(120 * time.Millisecond)
	before := calls.Load()
	time.Sleep(120 * time.Millisecond)
	if got := calls.Load(); got != before {
		t.Fatalf("planner ran %d extra times while idle: it is polling", got-before)
	}

	if _, err := env.engine.deps.Graph.RecordFact(ctx, env.task.ID, "", "external", "a fact", "test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return calls.Load() > before })
}

// evidenceSink adapts the evidence verifier to the engine's FindingSink at
// the wiring site (production uses the same shape in the web/CLI runner).
type evidenceSink struct{ v *evidence.Verifier }

func (s evidenceSink) Report(ctx context.Context, in *core.Intent, r *FindingReport) (string, bool, error) {
	sev := evidence.Severity(r.Severity)
	if sev == "" {
		sev = evidence.SevMedium
	}
	f, verified, err := s.v.Report(ctx, &evidence.ReportSpec{
		TaskID: in.TaskID, IntentID: in.ID, Module: "worker-" + in.ID[:8],
		Title: r.Title, Severity: sev, Detail: r.Detail, URL: r.URL,
		TrafficID: r.TrafficID, Quote: r.Quote, POE: evidence.POE(r.POE),
	})
	if err != nil {
		return "", false, err
	}
	return f.ID, verified, nil
}

// TestFindingRequiresBoundEvidenceAndQuote is invariant 5: a worker may
// report a candidate with any quote it likes, but only a bound request/
// response whose DECODED body carries that quote verbatim earns verdict
// "verified". Gzipped on purpose: the quote check must decode first.
func TestFindingRequiresBoundEvidenceAndQuote(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	evStore := evidence.NewMemoryStore()
	verifier := evidence.NewVerifier(evStore, ts, graph.New(graph.NewMemoryStore()))

	// The worker and its tool runner execute on the same goroutine, so a
	// plain variable carries the traffic id between turns without a race.
	var secretTrafficID string
	tools := toolRunnerFunc(func(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error) {
		rec := &traffic.Record{TaskID: in.TaskID, Method: "GET", URL: "https://example.com/admin", Status: 200}
		rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + string(gzipBytes(t, "admin panel: ADMIN_TOKEN_LEAKED")))
		if err := ts.Put(ctx, rec, []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResp); err != nil {
			t.Fatal(err)
		}
		secretTrafficID = rec.ID
		return &ToolResult{Summary: "fetched /admin", TrafficID: rec.ID}, nil
	})

	var turns atomic.Int32
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		switch turns.Add(1) {
		case 1:
			return Action{Kind: ActionTool, Name: "http"}, nil
		case 2: // correct quote, bound to the tool's traffic -> verified
			return Action{Kind: ActionWrite, Write: &Write{
				Kind: WriteFinding,
				Finding: &FindingReport{
					Title: "Admin token disclosed", Severity: "high", URL: "https://example.com/admin",
					TrafficID: secretTrafficID, Quote: "ADMIN_TOKEN_LEAKED", POE: "response_body_quote",
				},
			}}, nil
		case 3: // wrong quote on the same traffic -> suspected
			return Action{Kind: ActionWrite, Write: &Write{
				Kind: WriteFinding,
				Finding: &FindingReport{
					Title: "Admin token disclosed (typo)", Severity: "high", URL: "https://example.com/admin",
					TrafficID: secretTrafficID, Quote: "NOT_IN_BODY",
				},
			}}, nil
		default:
			return Action{Kind: ActionFinish, Summary: "reported"}, nil
		}
	})

	store := graph.NewMemoryStore()
	svc := graph.New(store)
	q := NewMemoryQueue()
	eng, err := NewWithDeps(Config{StagnationLimit: 20}, Deps{
		Graph: svc, Queue: q, Tools: tools, Findings: evidenceSink{v: verifier},
		Workers: []Worker{worker},
		Planner: PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
			switch {
			case len(view.Intents) == 0:
				return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "probe the admin panel"}}, nil
			case view.Intents[0].State == core.IntentDone:
				return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
			}
			return Decision{Kind: DecisionNoop}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: graph.NewID(), Target: "https://example.com", Goal: "prove", Mode: "safe", CompanyID: "co-e"}
	runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = eng.Run(runCtx, task) }()
	select {
	case <-done:
	case <-runCtx.Done():
		t.Fatal("engine did not finish")
	}

	findings, err := evStore.ListFindings(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 findings, got %d", len(findings))
	}
	verified, suspected := 0, 0
	for _, f := range findings {
		switch f.Verdict {
		case evidence.VerdictVerified:
			verified++
			rows, _ := evStore.ListEvidence(ctx, f.ID)
			if len(rows) == 0 || rows[0].VerifyStatus != evidence.VerifyVerified {
				t.Fatalf("verified finding lacks verified evidence: %+v", rows)
			}
		case evidence.VerdictSuspected:
			suspected++
		default:
			t.Fatalf("unexpected verdict %s", f.Verdict)
		}
	}
	if verified != 1 || suspected != 1 {
		t.Fatalf("verified=%d suspected=%d — the quote gate failed", verified, suspected)
	}
}

func TestPolicyPipelineCannotBeBypassed(t *testing.T) {
	t.Skip("P3: target gate -> scope -> budget -> approval -> sandbox -> trace -> framing")
}

func TestBudgetGatesLLMCall(t *testing.T) {
	t.Skip("P3: task and intent budgets gate every model call, with wrap-up reserve")
}

func TestCommandRunsOnlyInSandbox(t *testing.T) {
	t.Skip("P4: arbitrary commands execute only inside the sandbox boundary")
}

func TestToolOutputIsFramed(t *testing.T) {
	t.Skip("P3: every tool result is wrapped in a nonce-delimited untrusted frame")
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition did not become true before the deadline")
}
