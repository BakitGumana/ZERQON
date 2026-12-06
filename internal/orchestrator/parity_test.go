package orchestrator

// Parity tests for the ten reference project mechanics ZERQON is copying. Phase 1 fills
// the first four and the event-driven test; later phases keep their contract
// recorded here so the implementation cannot quietly drift.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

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

func TestFindingRequiresBoundEvidenceAndQuote(t *testing.T) {
	t.Skip("P2: verified requires a bound request/response and a verbatim quote")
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
