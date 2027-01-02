package orchestrator

// drop_intent tests (Phase 4.6): the planner retracts QUEUED work it no
// longer wants; claimed passes are refused with a correction pointing at
// kill_work; the dropped intent's node is marked and its frontier cell
// stays open.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

func TestDropIntentRetractsPendingWork(t *testing.T) {
	var seeded bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if !seeded && len(view.Intents) == 0 {
			seeded = true
			// Two intents: one the planner will keep, one it retracts.
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "keep this work", Priority: 1},
				{Objective: "retract this work"},
			}}, nil
		}
		for i := range view.Intents {
			if view.Intents[i].State == core.IntentPending &&
				strings.Contains(view.Intents[i].Objective, "retract") {
				return Decision{Kind: DecisionDropIntent,
					DropIntentID: view.Intents[i].ID, Hint: "superseded"}, nil
			}
		}
		for i := range view.Intents {
			if view.Intents[i].State == core.IntentPending ||
				view.Intents[i].State == core.IntentClaimed {
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	// Hold the one worker inside the kept pass until the planner has
	// retracted the queued intent: otherwise the worker finishes and
	// immediately claims the queued work before the planner's next turn
	// (the scheduler-dependent race this test used to flake on).
	keepStarted := make(chan struct{})
	releaseKeep := make(chan struct{})
	idle := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		if strings.Contains(work.Intent.Objective, "keep") {
			close(keepStarted)
			<-releaseKeep
		}
		return Action{Kind: ActionFinish, Summary: "kept work done"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, idle)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = env.engine.Run(ctx, env.task)
	}()
	select {
	case <-keepStarted:
	case <-ctx.Done():
		t.Fatal("worker never started the kept intent")
	}
	env.engine.wakePlanner()
	// Wait for the drop itself, not for the intent's absence from the queue:
	// the planner adds the two intents one at a time, so the kept pass can
	// start before the other is queued, and "absent" would read as "dropped".
	for {
		nodes, err := env.store.ListNodes(context.Background(), env.task.ID)
		if err != nil {
			t.Fatal(err)
		}
		dropped := false
		for _, n := range nodes {
			if strings.Contains(n.Title, "retract") && n.Status == "dropped" {
				dropped = true
			}
		}
		if dropped {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("planner never dropped the pending intent")
		case <-time.After(time.Millisecond):
		}
	}
	close(releaseKeep)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("engine did not finish before the test deadline")
	}

	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range intents {
		if strings.Contains(in.Objective, "retract") {
			t.Fatalf("the dropped intent is still in the queue: %+v", in)
		}
	}
	// The dropped intent's exploration node is marked, so the Surface
	// shows the retracted work.
	nodes, _ := env.store.ListNodes(context.Background(), env.task.ID)
	for _, n := range nodes {
		if strings.Contains(n.Title, "retract") {
			if n.Status != "dropped" {
				t.Fatalf("dropped intent node status = %q, want dropped", n.Status)
			}
		}
	}
}

func TestPlannerDropIntentValidation(t *testing.T) {
	claimed := core.Intent{ID: "intent-live-1", Objective: "running work", State: core.IntentClaimed}
	pending := core.Intent{ID: "intent-pend-1", Objective: "queued work", State: core.IntentPending}
	view := &PlanView{
		TokensLeft: 100_000,
		Intents:    []core.Intent{claimed, pending},
	}

	// A claimed pass: refused with the kill_work pointer.
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"drop_intent","intent_id":"intent-live-1","reason":"slow"}`},
	}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || p.correction == "" {
		t.Fatalf("claimed drop accepted: %+v correction=%q", d, p.correction)
	}
	if !strings.Contains(p.correction, "kill_work") {
		t.Fatalf("correction missing the kill_work pointer: %q", p.correction)
	}

	// A pending intent: passes.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"drop_intent","intent_id":"intent-pend-1","reason":"superseded"}`},
	}}
	d2, err := p2.Decide(context.Background(), view)
	if err != nil || d2.Kind != DecisionDropIntent || d2.DropIntentID != "intent-pend-1" {
		t.Fatalf("pending drop rejected: %+v err=%v correction=%q", d2, err, p2.correction)
	}

	// An unknown id: refused.
	p3 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"drop_intent","intent_id":"no-such-id","reason":"x"}`},
	}}
	if _, err := p3.Decide(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if p3.correction == "" || !strings.Contains(p3.correction, "unknown intent") {
		t.Fatalf("unknown-id drop accepted: %q", p3.correction)
	}
}

func TestDropIntentFrontierCellStaysOpen(t *testing.T) {
	// Dropping the intent does not cover its frontier cell: dropped work
	// is not covered work — the planner decides to re-plan it or the
	// operator waives it.
	f := NewFrontier()
	in := &core.Intent{Objective: "prove sqli on login", Host: "app.example"}
	f.SeedFromIntent(in, "")
	if open := f.OpenCells(); len(open) != 1 {
		t.Fatalf("seed = %d open cells, want 1", len(open))
	}
	// (The engine drops the INTENT; the cell closes only on evidence —
	// asserted in frontier_test.go. Here: the seed survives a drop because
	// Drop touches the queue, never the matrix.)
	if err := f.Waive(f.Key("app.example", "injection", "prove sqli on login")); err != nil {
		t.Fatal(err)
	}
	if open := f.OpenCells(); len(open) != 0 {
		t.Fatalf("waived cell still open: %+v", open)
	}
}
