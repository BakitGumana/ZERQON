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

	"github.com/BakitGumana/zerqon/internal/core"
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

// killRaceQueue fires a kill in the exact window the fix closes: the intent
// is CLAIMED (real Claim has returned) but the pass has not yet called
// registerIntentPass, so no cancel func exists. A kill there must still take
// effect, or a one-shot planner (and these test planners are one-shot) leaves
// the pass wedged until the deadline.
type killRaceQueue struct {
	Queue
	eng    *Engine
	armed  atomic.Bool
	killOK atomic.Bool
}

func (q *killRaceQueue) Claim(ctx context.Context, taskID, owner string, lease time.Duration) (*core.Intent, error) {
	in, err := q.Queue.Claim(ctx, taskID, owner, lease)
	if err != nil || in == nil || !q.armed.CompareAndSwap(true, false) {
		return in, err
	}
	// in is CLAIMED now and the worker has not left Claim, so the pass is
	// unregistered. Kill it right here, through the same judged path the
	// planner uses.
	q.killOK.Store(q.eng.KillIntent(in.ID))
	return in, err
}

// TestKillInClaimWindowIsNotLost: a kill that lands after Claim but before
// the pass registers must fail the pass, not be refused. Before the fix the
// kill returned false and the wedged pass blocked until the test deadline.
func TestKillInClaimWindowIsNotLost(t *testing.T) {
	planner := PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "wedged"}}, nil
		}
		if view.Pending+view.Claimed > 0 {
			return Decision{Kind: DecisionNoop}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, _ *WorkContext) (Action, error) {
		<-ctx.Done() // only the kill's cancel/marker ends this pass
		return Action{}, ctx.Err()
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	q := &killRaceQueue{Queue: env.queue, eng: env.engine}
	q.armed.Store(true)
	env.engine.deps.Queue = q

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()
	select {
	case <-env.engine.done:
	case <-ctx.Done():
		t.Fatal("engine did not finish: the kill in the claim window was lost")
	}
	if !q.killOK.Load() {
		t.Fatal("kill in the claim window returned false (refused)")
	}
	intents, err := q.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var dead *core.Intent
	for i := range intents {
		if intents[i].Objective == "wedged" {
			dead = &intents[i]
		}
	}
	if dead == nil || dead.State != core.IntentFailed {
		t.Fatalf("wedged intent not failed: %+v", dead)
	}
	if !strings.Contains(dead.ResultSummary, "killed by kill_work") {
		t.Fatalf("kill summary missing: %q", dead.ResultSummary)
	}
}
