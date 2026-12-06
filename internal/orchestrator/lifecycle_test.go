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
