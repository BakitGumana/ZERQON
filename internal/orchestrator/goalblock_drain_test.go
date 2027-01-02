package orchestrator

// Commit 1 of the goal_blocked fix: the strict loop must DRAIN in-flight
// attempts before it finishes on the no-learning guard, so a productive
// sibling dispatched in the same batch is never cancelled mid-pass. These
// tests assert executions and the terminal reason, not just an error.

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// strictEng builds a strict-mode engine with a scripted planner and worker.
func strictEng(t *testing.T, cfg Config, planner Planner, worker Worker) *Engine {
	t.Helper()
	cfg.Strict = true
	if cfg.Workers == 0 {
		cfg.Workers = 3
	}
	if cfg.Lease == 0 {
		cfg.Lease = time.Minute
	}
	if cfg.OOBPollInterval == 0 {
		cfg.OOBPollInterval = time.Hour
	}
	eng, err := NewWithDeps(cfg, Deps{
		Graph: graph.New(graph.NewMemoryStore()), Queue: NewMemoryQueue(),
		Planner: planner, Workers: []Worker{worker},
		Tools: &fakeToolRunner{}, Knowledge: knowledge.New(knowledge.NewMemoryStore()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// productiveAct records a tool observation then finishes, so the attempt
// commits evidence and counts as productive.
func productiveAct() Action {
	return Action{Kind: ActionTool, Name: "http_probe", Args: json.RawMessage(`{}`), Tokens: 10}
}

// dudAct finishes with no tool evidence and an incomplete marker, so the
// attempt is inconclusive - unproductive, which feeds the goal_blocked streak.
func dudAct() Action {
	return Action{Kind: ActionFinish, Summary: "findings=0 steps=8 no impact", Incomplete: "step_cap"}
}

// TestGoalBlockedDrainsBeforeFinishSavesProductiveSibling: with GoalAttempts=1
// and a batch of {dud, slow-productive}, the dud alone would trip the guard.
// The drain must let the slow sibling commit its evidence, which resets the
// streak, so the campaign reaches its own finish and the sibling is never
// interrupted.
func TestGoalBlockedDrainsBeforeFinishSavesProductiveSibling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var (
		mu        sync.Mutex
		dispatch  int
		finishDec int
		slowStart = make(chan struct{})
		release   = make(chan struct{})
	)
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if dispatch == 0 {
			dispatch++
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: IntentObjective(IntentKindExploit, "dud path"), Approach: "a", MaxTurns: 1},
				{Objective: IntentObjective(IntentKindExploit, "slow productive path"), Approach: "b", MaxTurns: 2},
			}}, nil
		}
		finishDec++
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
	})

	var interrupted atomic.Bool
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		slow := w.Intent.Objective == IntentObjective(IntentKindExploit, "slow productive path")
		if !slow {
			// The dud completes promptly - but only after the slow pass has
			// started, so the guard sees the slow sibling still in flight.
			<-slowStart
			return dudAct(), nil
		}
		if w.Turn == 0 {
			close(slowStart)
			return productiveAct(), nil // records evidence
		}
		// Turn 1: wait for the test to release, then finish. If the old code
		// cancelled us, ctx is already done.
		select {
		case <-release:
			return Action{Kind: ActionFinish, Summary: "findings=1 steps=2 impact proven"}, nil
		case <-ctx.Done():
			interrupted.Store(true)
			return Action{Kind: ActionFinish, Summary: "cancelled"}, nil
		}
	})

	eng := strictEng(t, Config{GoalAttempts: 1, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, planner, worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	done := make(chan struct{})
	go func() {
		_ = eng.Run(ctx, &core.Task{ID: "gb-drain", Target: "https://app.example.test", Goal: "prove"})
		close(done)
	}()
	// Let the slow pass reach turn 1, then release it a moment later so the
	// guard fires while it is genuinely in flight.
	<-slowStart
	time.Sleep(150 * time.Millisecond)
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("campaign did not finish in time")
	}

	if interrupted.Load() {
		t.Fatal("the productive sibling was cancelled by a premature goal_blocked finish")
	}
	if r := eng.TerminalReason(); r != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %q, want model_finish (the drain must let the sibling reset the streak)", r)
	}
}

// TestGoalBlockedStillFinishesWhenTrulyBlocked: two genuinely unproductive
// passes with GoalAttempts=1 must still end the campaign as goal_blocked -
// the drain re-judges, it does not disable the guard.
func TestGoalBlockedStillFinishesWhenTrulyBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var once sync.Once
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		sent := false
		once.Do(func() { sent = true })
		if sent {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: IntentObjective(IntentKindExploit, "dud one"), Approach: "a", MaxTurns: 1},
				{Objective: IntentObjective(IntentKindExploit, "dud two"), Approach: "b", MaxTurns: 1},
			}}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		return dudAct(), nil
	})

	eng := strictEng(t, Config{GoalAttempts: 1, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, planner, worker)
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	if err := eng.Run(ctx, &core.Task{ID: "gb-blocked", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r != core.ReasonGoalBlocked {
		t.Fatalf("terminal reason = %q, want goal_blocked", r)
	}
	if s := eng.Status(); s != core.TaskDone {
		t.Fatalf("status = %v, want done", s)
	}
}

// TestGoalBlockedDrainBoundedForWedgedPass: a pass that never returns must not
// hold the terminal path past one bounded drain. With a short drainWait the
// campaign closes goal_blocked after draining once.
func TestGoalBlockedDrainBoundedForWedgedPass(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	wedge := make(chan struct{})
	t.Cleanup(func() { close(wedge) })
	var once sync.Once
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if view.Pending > 0 || view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		sent := false
		once.Do(func() { sent = true })
		if sent {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: IntentObjective(IntentKindExploit, "dud"), Approach: "a", MaxTurns: 1},
				{Objective: IntentObjective(IntentKindExploit, "wedged"), Approach: "b", MaxTurns: 1},
			}}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		if w.Intent.Objective == IntentObjective(IntentKindExploit, "wedged") {
			select {
			case <-wedge:
			case <-ctx.Done():
			}
			return Action{Kind: ActionFinish, Summary: "unwedged"}, nil
		}
		return dudAct(), nil
	})

	eng := strictEng(t, Config{GoalAttempts: 1, TaskBudget: 5_000_000, TaskTurns: 100, IntentBudget: 500_000, StagnationLimit: 1000}, planner, worker)
	eng.drainWait = 500 * time.Millisecond
	eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return nil }

	start := time.Now()
	if err := eng.Run(ctx, &core.Task{ID: "gb-wedged", Target: "https://app.example.test", Goal: "prove"}); err != nil {
		t.Fatal(err)
	}
	if r := eng.TerminalReason(); r != core.ReasonGoalBlocked {
		t.Fatalf("terminal reason = %q, want goal_blocked", r)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("a wedged pass held the campaign for %s - the drain is not bounded", elapsed)
	}
}
