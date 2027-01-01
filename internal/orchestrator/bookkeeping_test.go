package orchestrator

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

type blockingTool struct{ started chan struct{} }

func (b blockingTool) Execute(ctx context.Context, _ *core.Intent, _ *ToolCall) (*ToolResult, error) {
	close(b.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

// A kill unwinds the tool call that is running, not just the next step.
func TestKillCancelsTheRunningToolCall(t *testing.T) {
	worker := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionTool, Name: "http"}, nil
	})
	env := newTestEnv(t, Config{}, PlannerFunc(nil), worker)
	tool := blockingTool{started: make(chan struct{})}
	e := env.engine
	e.deps.Tools, e.task = tool, env.task
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.deps.Graph.CreateTask(ctx, env.task); err != nil {
		t.Fatal(err)
	}
	go func() {
		<-tool.started
		e.KillIntent("i1")
	}()
	state, summary := e.runIntent(ctx, "w", &core.Intent{ID: "i1", TaskID: env.task.ID, MaxTurns: 3})
	if ctx.Err() != nil {
		t.Fatal("the kill did not reach the tool call")
	}
	if state != core.IntentFailed || summary != killError {
		t.Fatalf("state=%s summary=%q", state, summary)
	}
}

// flakyQueue fails its first claims the way a database blip does.
type flakyQueue struct {
	Queue
	failures atomic.Int32
}

func (q *flakyQueue) Claim(ctx context.Context, taskID, owner string, lease time.Duration) (*core.Intent, error) {
	if q.failures.Add(-1) >= 0 {
		return nil, errors.New("connection reset by peer")
	}
	return q.Queue.Claim(ctx, taskID, owner, lease)
}

func TestWorkerSurvivesTransientClaimErrors(t *testing.T) {
	var ran atomic.Bool
	planner := PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "probe"}}, nil
		}
		if view.Pending+view.Claimed > 0 {
			return Decision{Kind: DecisionNoop}, nil
		}
		return Decision{Kind: DecisionFinish}, nil
	})
	worker := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		ran.Store(true)
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 10}, planner, worker)
	q := &flakyQueue{Queue: env.queue}
	q.failures.Store(2)
	env.engine.deps.Queue = q
	env.run(t)
	if !ran.Load() {
		t.Fatal("the only worker exited on a transient claim error")
	}
}

func TestRetryClaimStopsOnClosedQueueAndShutdown(t *testing.T) {
	q := NewMemoryQueue()
	q.Close()
	_, err := q.Claim(context.Background(), "t", "w", time.Minute)
	if retryClaim(context.Background(), "w", err, 0) {
		t.Fatalf("a closed queue must end the worker: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if retryClaim(ctx, "w", errors.New("x"), 0) {
		t.Fatal("shutdown must end the worker")
	}
}

func TestCompleteAsPendingLeavesNoResult(t *testing.T) {
	ctx := context.Background()
	q := NewMemoryQueue()
	if err := q.Add(ctx, &core.Intent{ID: "i", TaskID: "t"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "t", "w", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, "i", "w", core.IntentPending, "cancelled"); err != nil {
		t.Fatal(err)
	}
	got, _ := q.Pending(ctx, "t")
	if len(got) != 1 || got[0].State != core.IntentPending || !got[0].FinishedAt.IsZero() || got[0].ResultSummary != "" {
		t.Fatalf("requeued intent: %+v", got)
	}
}

// hungQueue answers a count only when its context ends.
type hungQueue struct{ Queue }

func (hungQueue) Counts(ctx context.Context, _ string) (int, int, error) {
	<-ctx.Done()
	return 0, 0, ctx.Err()
}

func TestStallGuardHonoursTheLoopContext(t *testing.T) {
	env := newTestEnv(t, Config{}, PlannerFunc(nil), WorkerFunc(nil))
	env.engine.task = env.task
	env.engine.deps.Queue = hungQueue{env.queue}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { env.engine.workInFlight(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the guard ignored its context")
	}
}

// An environment retry works the same ground as the intent it replaces.
func TestEnvironmentRetryReusesItsCells(t *testing.T) {
	first := &core.Intent{Objective: IntentObjective("recon", "map the api"), Host: "app.example"}
	retry := *first
	retry.Objective += " (retry 1/2)"
	f, c := NewFrontier(), NewCoverage()
	for _, in := range []*core.Intent{first, &retry} {
		f.SeedFromIntent(in, "app.example")
		c.RegisterForIntent(in)
	}
	if len(f.Cells()) != 1 || len(c.Cells()) != 1 {
		t.Fatalf("frontier=%d coverage=%d, want one cell each", len(f.Cells()), len(c.Cells()))
	}
	f.CoverForIntent(&retry, "app.example", "mapped")
	if open := f.OpenCells(); len(open) != 0 {
		t.Fatalf("the retry's evidence left the cell open: %+v", open)
	}
}

// A bounced finish is superseded once the model answers with new work.
func TestAddIntentSupersedesTheBouncedFinish(t *testing.T) {
	turn := 0
	var env *testEnv
	planner := PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		turn++
		switch {
		case turn == 1:
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil // bounced
		case len(view.Intents) == 0:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "answer the bounce"}}, nil
		}
		// Keep the noops coming: the second idle one reaches the stall limit,
		// while a stale bounced finish would close on the first.
		time.AfterFunc(20*time.Millisecond, env.engine.wakePlanner)
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	env = newTestEnv(t, Config{StagnationLimit: 2}, planner, worker)
	f := NewFrontier()
	f.SeedFromIntent(&core.Intent{Objective: "open cell", Host: "example.com"}, "example.com")
	env.engine.deps.Frontier = f
	env.run(t)
	if got := env.engine.TerminalReason(); got != core.ReasonNoIntents {
		t.Fatalf("terminal = %s, want no_intents: the stale finish closed the run", got)
	}
}
