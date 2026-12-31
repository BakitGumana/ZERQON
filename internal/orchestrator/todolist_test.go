package orchestrator

// Todolist gating end to end: an intent whose goal depends on an unproved
// goal is not claimable, a proof wakes the worker parked on the gate, and an
// intent that references an unknown goal is rejected instead of stalling.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

func goalByTitle(goals []core.Goal, title string) *core.Goal {
	for i := range goals {
		if goals[i].Title == title {
			return &goals[i]
		}
	}
	return nil
}

// TestBlockedIntentWaitsForDependency walks a two-step chain: the exploit goal
// depends on recon, and its intent is queued before recon is proved. The
// intent must report Blocked and must not be counted as runnable work; the
// proof then unblocks it without any polling.
func TestBlockedIntentWaitsForDependency(t *testing.T) {
	released := make(chan struct{})
	var releaseOnce sync.Once
	var mu sync.Mutex
	var ran []string

	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		recon := goalByTitle(view.Goals, "recon")
		exploit := goalByTitle(view.Goals, "exploit")
		intentsFor := func(goalID string) (total, done int) {
			for _, in := range view.Intents {
				if in.GoalID != goalID {
					continue
				}
				total++
				if in.State == core.IntentDone {
					done++
				}
			}
			return total, done
		}
		switch {
		case recon == nil:
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "recon", Body: "map the surface"}}, nil
		case exploit == nil:
			if total, _ := intentsFor(recon.ID); total == 0 {
				return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
					Objective: "[recon] recon the target", GoalID: recon.ID, MaxTurns: 1,
				}}, nil
			}
			// Queue the dependent goal AND its intent before recon is proved,
			// so the intent has to wait on the gate.
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{
				Title: "exploit", Body: "prove impact", DependsOn: []string{recon.ID},
			}}, nil
		case exploit.Status == core.GoalOpen:
			total, done := intentsFor(exploit.ID)
			if total == 0 {
				return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
					Objective: "[exploit] exploit the target", GoalID: exploit.ID, MaxTurns: 1,
				}}, nil
			}
			if recon.Status == core.GoalOpen {
				// Hold the proof until the test has observed the blocked
				// intent, then prove and let the gate release it.
				releaseOnce.Do(func() { <-released })
				return Decision{Kind: DecisionProveGoal, GoalID: recon.ID}, nil
			}
			if done == total {
				return Decision{Kind: DecisionProveGoal, GoalID: exploit.ID}, nil
			}
			return Decision{Kind: DecisionNoop}, nil
		default:
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		ran = append(ran, work.Intent.Objective)
		mu.Unlock()
		return Action{Kind: ActionFinish, Summary: "ok"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	// The exploit intent is queued but blocked: no runnable work, and the
	// intent itself is flagged for the planner's read model.
	waitFor(t, func() bool {
		intents, _ := env.queue.Pending(context.Background(), env.task.ID)
		for _, in := range intents {
			if in.Objective == "[exploit] exploit the target" {
				return in.Blocked
			}
		}
		return false
	})
	// The recon intent may still be running here; once it is done the
	// blocked intent is all that is left, and it must not be counted.
	waitFor(t, func() bool {
		pending, claimed, _ := env.queue.Counts(context.Background(), env.task.ID)
		return pending == 0 && claimed == 0
	})
	mu.Lock()
	if len(ran) != 1 || ran[0] != "[recon] recon the target" {
		t.Errorf("blocked intent ran before its dependency was proved: %v", ran)
	}
	mu.Unlock()

	close(released)

	select {
	case <-env.engine.done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine never finished after the dependency was proved")
	}
	if env.engine.TerminalReason() != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s", env.engine.TerminalReason())
	}

	mu.Lock()
	got := append([]string(nil), ran...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "[recon] recon the target" || got[1] != "[exploit] exploit the target" {
		t.Fatalf("intents ran as %v, want recon then exploit", got)
	}

	goals, err := env.store.ListGoals(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	exploit := goalByTitle(goals, "exploit")
	recon := goalByTitle(goals, "recon")
	if exploit == nil || recon == nil {
		t.Fatal("goals missing from the store")
	}
	if len(exploit.DependsOn) != 1 || exploit.DependsOn[0] != recon.ID {
		t.Fatalf("stored dependency = %v, want [%s]", exploit.DependsOn, recon.ID)
	}
	if exploit.Status != core.GoalProved || recon.Status != core.GoalProved {
		t.Fatalf("goal statuses = %s/%s, want both proved", recon.Status, exploit.Status)
	}
}

// TestIntentWithUnknownGoalIsRejected: the engine refuses an intent whose
// goal id does not exist, traces the rejection, and lets the stagnation guard
// close the run instead of leaving an unclaimable intent behind.
func TestIntentWithUnknownGoalIsRejected(t *testing.T) {
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: "[recon] work on a goal that does not exist", GoalID: "ghost-goal", MaxTurns: 1,
		}}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 2}, planner, worker)
	env.run(t)

	if env.engine.Status() != core.TaskDone || env.engine.TerminalReason() != core.ReasonNoIntents {
		t.Fatalf("run ended %s/%s, want done/no_intents", env.engine.Status(), env.engine.TerminalReason())
	}
	intents, _ := env.queue.Pending(context.Background(), env.task.ID)
	if len(intents) != 0 {
		t.Fatalf("rejected intent reached the queue: %v", intents)
	}
}
