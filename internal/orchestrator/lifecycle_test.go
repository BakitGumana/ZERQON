package orchestrator

// Lifecycle contract tests: drain lets queued work finish, stop cancels and
// leaves the intent reclaimable, and the deadline contract reports timeout.

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestDrainFinishesQueuedWork(t *testing.T) {
	var done atomic.Int32
	var startedOnce sync.Once
	started := make(chan struct{})
	release := make(chan struct{})

	// Two intents are queued up front; the worker parks inside the first one
	// until the test drains, proving drain never abandons in-flight work.
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		finished := 0
		for _, in := range view.Intents {
			if in.State == core.IntentDone {
				finished++
			}
		}
		switch {
		case len(view.Intents) == 0:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "job a"}}, nil
		case len(view.Intents) == 1:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "job b"}}, nil
		case finished == 2:
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		if work.Turn == 0 && work.Intent.Objective == "job a" {
			startedOnce.Do(func() { close(started) })
			select {
			case <-release:
			case <-ctx.Done():
				return Action{}, ctx.Err()
			}
		}
		done.Add(1)
		return Action{Kind: ActionFinish, Summary: "ok"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	<-started // intent a is claimed and parked
	env.engine.Drain()
	close(release)

	select {
	case <-env.engine.done:
	case <-time.After(3 * time.Second):
		t.Fatal("drain never completed")
	}
	if done.Load() != 2 {
		t.Fatalf("drained task completed %d intents, want 2", done.Load())
	}
	if env.engine.Status() != core.TaskDone || env.engine.TerminalReason() != core.ReasonOperator {
		t.Fatalf("drain ended as %s/%s", env.engine.Status(), env.engine.TerminalReason())
	}
}

func TestStopCancelsAndLeavesIntentReclaimable(t *testing.T) {
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "long job"}}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		<-ctx.Done()
		return Action{}, ctx.Err()
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	waitFor(t, func() bool {
		_, claimed, _ := env.queue.Counts(context.Background(), env.task.ID)
		return claimed == 1
	})
	env.engine.Stop()

	select {
	case <-env.engine.done:
	case <-time.After(3 * time.Second):
		t.Fatal("stop never completed")
	}
	if env.engine.Status() != core.TaskCancelled {
		t.Fatalf("status after stop = %s", env.engine.Status())
	}
	// The claimed intent must be pending again (not failed), so a revive can
	// hand it to a fresh worker with its spent budget intact. The worker
	// returns its lease right after the task closes, so wait for it.
	waitFor(t, func() bool {
		pending, claimed, _ := env.queue.Counts(context.Background(), env.task.ID)
		return pending == 1 && claimed == 0
	})
	intents, _ := env.queue.Pending(context.Background(), env.task.ID)
	if len(intents) == 1 && intents[0].State != core.IntentPending {
		t.Fatalf("intent state after stop = %s", intents[0].State)
	}
}

func TestDeadlineContractReportsTimeout(t *testing.T) {
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{
		StagnationLimit: 1000, // let the deadline fire, not stagnation
		TaskDeadline:    80 * time.Millisecond,
	}, planner, worker)

	if err := env.engine.Run(context.Background(), env.task); err != nil {
		t.Fatal(err)
	}
	if env.engine.Status() != core.TaskFailed {
		t.Fatalf("status after deadline = %s", env.engine.Status())
	}
	if env.engine.TerminalReason() != core.ReasonTimeout {
		t.Fatalf("terminal reason = %s, want timeout", env.engine.TerminalReason())
	}
}

func TestEngineStopsWhenTodolistComplete(t *testing.T) {
	// The planner proves its goal and then never says finish - exactly the
	// live failure where a satisfied goal kept the run burning budget on
	// verify passes. The FIRST complete wake is the planner's FINAL REVIEW
	// (one last word: finish, or plan more); the rule closes the campaign
	// with goal_proved on the SECOND still-complete wake, so a planner
	// that never finishes still cannot spin forever.
	var finalReviews atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		goals := planGoals(view)
		if len(goals) == 0 {
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{
				Title: "find the exposed endpoint",
				Body:  "an exposed endpoint is recorded as a finding",
			}}, nil
		}
		if goals[0].Status != core.GoalProved {
			return Decision{Kind: DecisionProveGoal, GoalID: goals[0].ID}, nil
		}
		// The final review: this planner declines both to finish and to
		// plan more (a noop). The rule - not this decision - must be what
		// closes the campaign, on the next wake.
		finalReviews.Add(1)
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "ok"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 1000}, planner, worker)

	if err := env.engine.Run(context.Background(), env.task); err != nil {
		t.Fatal(err)
	}
	if n := finalReviews.Load(); n == 0 {
		t.Fatal("the planner never got its final-review turn")
	} else if n > 1 {
		t.Fatalf("final reviews = %d, want exactly one before the rule closes", n)
	}
	if env.engine.Status() != core.TaskDone {
		t.Fatalf("status after todolist completion = %s", env.engine.Status())
	}
	if env.engine.TerminalReason() != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s, want goal_proved", env.engine.TerminalReason())
	}
	// The goal the planner created really is proved on the graph.
	ov, err := graph.New(env.store).Overview(context.Background(), env.task.ID)
	if err != nil || len(ov.Goals) != 1 || ov.Goals[0].Status != core.GoalProved {
		t.Fatalf("goal not proved on the graph: %v %+v", err, ov.Goals)
	}
}

// TestTodolistFinalReviewContinues pins the live failure's fix: a planner
// that proved an easier goal than the task goal gets its final-review turn,
// and using it to plan the NEXT goal actually continues the campaign - the
// todolist-completion rule must not close on the first complete wake.
// Mirrors the observed run: a recon goal proved from the findings, and the
// final review is where the model plans the follow-up (use what recon
// found).
func TestTodolistFinalReviewContinues(t *testing.T) {
	var reviewed atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		goals := planGoals(view)
		if len(goals) == 0 {
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{
				Title: "map the login",
				Body:  "a login form is recorded",
			}}, nil
		}
		// The first open goal needs its intent, then its proof.
		for _, g := range goals {
			if g.Status == core.GoalProved {
				continue
			}
			hasIntent := false
			for _, in := range view.Intents {
				if in.GoalID == g.ID {
					hasIntent = true
					break
				}
			}
			if !hasIntent {
				return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
					Objective: "[recon] work on: " + g.Title, GoalID: g.ID, MaxTurns: 1,
				}}, nil
			}
			return Decision{Kind: DecisionProveGoal, GoalID: g.ID}, nil
		}
		// Every goal proved, queue empty: the final review.
		if view.FinalReview && !reviewed.Swap(true) {
			// The last word: the task goal is NOT achieved - plan the next
			// goal toward it, exactly like the live run should have (use
			// the credentials its own workers found).
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{
				Title: "use the found credentials",
				Body:  "an authentication attempt is recorded",
			}}, nil
		}
		// Second final review: the planner is done; the rule closes on
		// the next (self-scheduled) wake.
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "ran it"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 1000}, planner, worker)

	if err := env.engine.Run(context.Background(), env.task); err != nil {
		t.Fatal(err)
	}
	if !reviewed.Load() {
		t.Fatal("the planner never received its final review")
	}
	// The second goal EXISTS and is proved: the final review's plan was
	// honored, not discarded by an early close.
	ov, err := graph.New(env.store).Overview(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	second := goalByTitle(ov.Goals, "use the found credentials")
	if second == nil {
		t.Fatal("the goal planned on the final review never landed - the engine closed too early")
	}
	if second.Status != core.GoalProved {
		t.Fatalf("second goal status = %s, want proved", second.Status)
	}
	if env.engine.TerminalReason() != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s, want goal_proved", env.engine.TerminalReason())
	}
}

func TestPlannerFindingsMergeOrdersBySeverity(t *testing.T) {
	// The planner's evidence view merges both stores, most severe first,
	// capped - a truncated list must keep the findings that matter.
	briefs := plannerFindingsFrom(
		[]evidence.Finding{
			{Title: "Open redirect", Severity: "medium", URL: "http://t/redirect", Verdict: "confirmed"},
		},
		[]storage.Finding{
			{Finding: core.Finding{Title: "Exposed /.env", Severity: "critical", Asset: "/.env", Verdict: "confirmed"}},
			{Finding: core.Finding{Title: "Missing CSP", Severity: "low", Asset: "/", Verdict: "suspected"}},
		},
	)
	if len(briefs) != 3 {
		t.Fatalf("merged %d briefs, want 3", len(briefs))
	}
	if briefs[0].Title != "Exposed /.env" || briefs[0].Source != "scan" {
		t.Fatalf("critical scan finding not first: %+v", briefs[0])
	}
	if briefs[1].Title != "Open redirect" || briefs[1].Source != "evidence" || briefs[1].Asset != "http://t/redirect" {
		t.Fatalf("evidence finding not second with its url: %+v", briefs[1])
	}
}
