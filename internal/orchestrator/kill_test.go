package orchestrator

// kill_work tests (Phase 4.6): the planner retires a wedged RUNNING pass;
// the pass unwinds and completes FAILED with the mutation lease released;
// a kill of an idle id is refused and the planner re-decides.

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// runKill runs the engine with a generous deadline: the kill flow hops
// several goroutines (planner -> queue -> pass -> completion -> planner),
// and under full-suite load the shared 3s deadline is too tight.
func runKill(t *testing.T, env *testEnv) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()
	select {
	case <-env.engine.done:
	case <-ctx.Done():
		t.Fatal("engine did not finish before the test deadline")
	}
}

// TestKillWorkRetiresWedgedPass e2e: the planner queues an intent whose
// pass would run forever; on the next wake it kills the pass, which
// completes FAILED and the planner finishes honestly.
func TestKillWorkRetiresWedgedPass(t *testing.T) {
	var killed atomic.Bool
	var intentID atomic.Value // string
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 && !killed.Load() {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "wedged objective",
			}}, nil
		}
		// Deterministic: wait for the pass to CLAIM, then kill it; while it
		// is pending, wait. Nothing pending/claimed (the failed completion)
		// means finish.
		for i := range view.Intents {
			switch view.Intents[i].State {
			case core.IntentClaimed:
				if killed.CompareAndSwap(false, true) {
					intentID.Store(view.Intents[i].ID)
					return Decision{Kind: DecisionKillWork, KillIntentID: view.Intents[i].ID,
						Hint: "going nowhere"}, nil
				}
				return Decision{Kind: DecisionNoop}, nil
			case core.IntentPending:
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	// A wedged pass: announces itself with a FACT (a real pass's first
	// observations do exactly this - RecordFact wakes the planner, which
	// then sees the pass CLAIMED and kills it), then blocks until the kill
	// cancels it. (A trace would NOT wake the planner - AddTrace is
	// deliberately non-notifying.)
	var env *testEnv
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		_, _ = env.engine.deps.Graph.RecordFact(ctx, work.Intent.TaskID, work.Intent.ID,
			"pass started", "probe launched", "worker")
		<-ctx.Done()
		return Action{}, ctx.Err()
	})
	env = newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	runKill(t, env)

	if !killed.Load() {
		t.Fatal("the planner never issued the kill")
	}
	// The killed intent completed FAILED with the kill summary.
	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var dead *core.Intent
	for i := range intents {
		if intents[i].ID == intentID.Load().(string) {
			dead = &intents[i]
		}
	}
	if dead == nil {
		t.Fatalf("killed intent missing from the queue: %+v", intents)
	}
	if dead.State != core.IntentFailed {
		t.Fatalf("killed pass state = %s, want failed", dead.State)
	}
	if !strings.Contains(dead.ResultSummary, "killed by kill_work") {
		t.Fatalf("kill summary missing: %q", dead.ResultSummary)
	}
}

// TestKillIntentOnlyRunningPinsRefusal: killing an unknown or idle id is a
// no-op - the engine refuses, the planner re-decides.
func TestKillIntentOnlyRunning(t *testing.T) {
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if eng.KillIntent("no-such-intent") {
		t.Fatal("killing an unknown intent reported success")
	}

	// A registered pass: the kill cancels its context.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng2, _ := New(Config{})
	eng2.deps.Graph = nil // not needed for the registry
	passCtx, unregister := eng2.registerIntentPass(ctx, "intent-live")
	defer unregister()
	select {
	case <-passCtx.Done():
		t.Fatal("the pass context cancelled before the kill")
	default:
	}
	if !eng2.KillIntent("intent-live") {
		t.Fatal("killing a running pass reported failure")
	}
	select {
	case <-passCtx.Done():
	default:
		t.Fatal("the kill did not cancel the pass context")
	}
	// A second kill is a no-op (the pass unregistered itself on completion).
	if eng2.KillIntent("intent-live") {
		t.Fatal("double kill reported success")
	}
}

// TestKilledPassReleasesMutationLease: the killed pass completes through
// the normal path, so its mutation lease releases (write-enabled safety).
func TestKilledPassReleasesMutationLease(t *testing.T) {
	var killed atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 && !killed.Load() {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "wedged mutation", Mutation: true, Host: "app.example",
			}}, nil
		}
		for i := range view.Intents {
			switch view.Intents[i].State {
			case core.IntentClaimed:
				if killed.CompareAndSwap(false, true) {
					return Decision{Kind: DecisionKillWork, KillIntentID: view.Intents[i].ID}, nil
				}
				return Decision{Kind: DecisionNoop}, nil
			case core.IntentPending:
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		<-ctx.Done()
		return Action{}, ctx.Err()
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	runKill(t, env)

	// The lease released with the completion.
	leases, err := env.engine.deps.Graph.MutationLeases(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 0 {
		t.Fatalf("mutation lease leaked after the kill: %+v", leases)
	}
	_ = time.Second
}
