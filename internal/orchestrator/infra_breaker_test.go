package orchestrator

// The strict infra breaker: an environment/provider failure is the
// execution layer's fault, not a verdict on the target. It must be NEUTRAL
// for the goal_blocked streak and instead feed a separate infra breaker that
// closes the campaign as a failure. One outage that fells a whole batch must
// count once.

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// envAct and providerAct return an unproductive pass classified as an execution-layer
// failure: environment (docker down) or provider (model died).
func envAct() Action {
	return Action{Kind: ActionFinish, Summary: "exploiter error: cannot connect to the Docker daemon", Incomplete: "setup"}
}
func providerAct() Action {
	return Action{Kind: ActionFinish, Summary: "exploiter error: model stream died", Incomplete: "error"}
}

// oneAtATimePlanner dispatches a single exploit intent whenever the queue is
// idle, counting dispatches, then optionally finishes after `stopAfter`.
func oneAtATimePlanner(dispatches *atomic.Int32, stopAfter int32) Planner {
	return PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		n := dispatches.Load()
		if stopAfter > 0 && n >= stopAfter {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
		}
		// A distinct objective each time: the strict loop refuses a repeated
		// approach signature, and a refused intent never runs.
		n = dispatches.Add(1)
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: IntentObjective(IntentKindExploit, fmt.Sprintf("path %d", n)), Approach: "a", MaxTurns: 1,
		}}, nil
	})
}

func TestStrictInfraBreakerClosesEnvironmentNotGoalBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var dispatches, ran atomic.Int32
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		ran.Add(1)
		return envAct(), nil
	})
	// GoalAttempts 0: only the infra breaker can close it.
	eng := strictEng(t, Config{GoalAttempts: 0, EnvFailLimit: 3, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, oneAtATimePlanner(&dispatches, 0), worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	if err := eng.Run(ctx, &core.Task{ID: "infra-env", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r != core.ReasonEnvironment {
		t.Fatalf("terminal reason = %q, want environment (not goal_blocked)", r)
	}
	if s := eng.Status(); s != core.TaskFailed {
		t.Fatalf("status = %v, want failed", s)
	}
	if n := ran.Load(); n != 3 {
		t.Fatalf("ran %d passes, want exactly 3 (EnvFailLimit)", n)
	}
}

func TestStrictInfraBreakerClosesProviderAsError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var dispatches, ran atomic.Int32
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		ran.Add(1)
		return providerAct(), nil
	})
	eng := strictEng(t, Config{GoalAttempts: 0, EnvFailLimit: 3, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, oneAtATimePlanner(&dispatches, 0), worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	if err := eng.Run(ctx, &core.Task{ID: "infra-prov", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r != core.ReasonError {
		t.Fatalf("terminal reason = %q, want error (provider)", r)
	}
	if n := ran.Load(); n != 3 {
		t.Fatalf("ran %d passes, want exactly 3", n)
	}
}

// TestStrictInfraFailureIsNeutralForGoalStreak: dud, env, dud with
// GoalAttempts=2. The env failure in the middle must neither count nor reset
// the streak, so the two duds still trip goal_blocked.
func TestStrictInfraFailureIsNeutralForGoalStreak(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var n, ran atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		i := n.Add(1)
		if i > 3 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
		}
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: IntentObjective(IntentKindExploit, fmt.Sprintf("path %d", i)), Approach: "a", MaxTurns: 1,
		}}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		if ran.Add(1) == 2 {
			return envAct(), nil // middle pass is an infra failure
		}
		return dudAct(), nil
	})
	// EnvFailLimit high so the single env failure cannot trip the infra breaker.
	eng := strictEng(t, Config{GoalAttempts: 2, EnvFailLimit: 99, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, planner, worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	if err := eng.Run(ctx, &core.Task{ID: "infra-neutral", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r != core.ReasonGoalBlocked {
		t.Fatalf("terminal reason = %q, want goal_blocked (the two duds count; the infra pass is neutral)", r)
	}
	if got := ran.Load(); got != 3 {
		t.Fatalf("%d passes ran, want 3: the infra pass must not count toward the limit of 2", got)
	}
}

// TestStrictInfraEpochCountsBatchOnce: a batch of 4 concurrent env failures
// shares one epoch and must count once, so the breaker (limit 3) does not
// trip; the campaign survives to its own finish.
func TestStrictInfraEpochCountsBatchOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var dispatched atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		if dispatched.CompareAndSwap(false, true) {
			batch := make([]*core.Intent, 4)
			for i := range batch {
				batch[i] = &core.Intent{Objective: IntentObjective(IntentKindExploit, string(rune('a'+i))+" path"), Approach: "x", MaxTurns: 1}
			}
			return Decision{Kind: DecisionAddIntent, Intents: batch}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
	})
	// Barrier: hold all 4 passes until every one has started, so they share
	// the same infra epoch read at dispatch.
	var mu sync.Mutex
	started := 0
	gate := make(chan struct{})
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		mu.Lock()
		started++
		if started == 4 {
			close(gate)
		}
		mu.Unlock()
		select {
		case <-gate:
		case <-ctx.Done():
		}
		return envAct(), nil
	})
	eng := strictEng(t, Config{Workers: 5, GoalAttempts: 0, EnvFailLimit: 3, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, planner, worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	if err := eng.Run(ctx, &core.Task{ID: "infra-epoch", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r == core.ReasonEnvironment {
		t.Fatalf("four concurrent env failures in one batch tripped the breaker - the epoch dedup failed")
	}
	if got := eng.infraStreakValue(); got != 1 {
		t.Fatalf("infra streak = %d after one batch of 4, want 1", got)
	}
}

// TestRebuildUnproductiveStreakSkipsInfra: on resume, infra failures are
// neutral; unknown and non-infra failures still count.
func TestRebuildUnproductiveStreakSkipsInfra(t *testing.T) {
	mk := func(seq int64, fail knowledge.FailureClass) knowledge.Attempt {
		return knowledge.Attempt{
			Seq: seq, State: knowledge.AttemptCompleted, Valid: false,
			Objective: IntentObjective(IntentKindExploit, "x"), Failure: fail,
		}
	}
	// Newest first by seq: unknown, environment, unknown. The env one is
	// neutral, so the streak counts the two unknowns.
	snap := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		mk(1, knowledge.FailureUnknown),
		mk(2, knowledge.FailureEnvironment),
		mk(3, knowledge.FailureUnknown),
	}}
	if got := rebuildUnproductiveStreak(snap); got != 2 {
		t.Fatalf("streak = %d, want 2 (infra skipped, two unknowns count)", got)
	}
	// A learned pass still ends the walk regardless of infra in between.
	snap2 := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		mk(1, knowledge.FailureUnknown),
		{Seq: 2, State: knowledge.AttemptCompleted, Valid: true, Objective: IntentObjective(IntentKindExploit, "x")},
		mk(3, knowledge.FailureUnknown),
	}}
	if got := rebuildUnproductiveStreak(snap2); got != 1 {
		t.Fatalf("streak = %d, want 1 (walk stops at the learned pass)", got)
	}
}

// TestInfraFailureHelper pins which classes are execution-layer faults.
func TestInfraFailureHelper(t *testing.T) {
	for c, want := range map[knowledge.FailureClass]bool{
		knowledge.FailureEnvironment: true, knowledge.FailureProvider: true,
		knowledge.FailureUnknown: false, knowledge.FailurePolicy: false,
		knowledge.FailureTool: false, knowledge.FailureTarget: false, knowledge.FailureNone: false,
	} {
		if got := infraFailure(c); got != want {
			t.Errorf("infraFailure(%q) = %v, want %v", c, got, want)
		}
	}
}

// infraStreakValue reads the breaker counter under the lock (test helper).
func (e *Engine) infraStreakValue() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.infraStreak
}
