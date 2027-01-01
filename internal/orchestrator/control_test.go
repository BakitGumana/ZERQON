package orchestrator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// The production loop carries out the planner's drop_intent and kill_work,
// and refuses them with a reason when there is nothing to act on.
func TestStrictLoopDropsAndKills(t *testing.T) {
	worker := WorkerFunc(func(ctx context.Context, _ *WorkContext) (Action, error) {
		<-ctx.Done() // wedged until someone ends it
		return Action{}, ctx.Err()
	})
	const report = "nothing reachable"
	var steps, corrections []string
	planner := PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if view.Correction != "" {
			corrections = append(corrections, view.Correction)
		}
		var queued, running string
		for _, in := range view.Intents {
			switch in.State {
			case core.IntentPending:
				queued = in.ID
			case core.IntentClaimed:
				running = in.ID
			}
		}
		step := func(s string, d Decision) (Decision, error) {
			steps = append(steps, s)
			return d, nil
		}
		switch {
		case len(steps) == 0:
			return step("add", Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "first", Approach: "a", Expected: "x", EvidenceExpectation: "http_exchange"},
				{Objective: "second", Approach: "b", Expected: "x", EvidenceExpectation: "http_exchange"}}})
		case steps[len(steps)-1] == "add" && running != "" && queued != "":
			return step("drop", Decision{Kind: DecisionDropIntent, DropIntentID: queued})
		case steps[len(steps)-1] == "drop":
			return step("kill", Decision{Kind: DecisionKillWork, KillIntentID: running})
		case steps[len(steps)-1] == "kill" && running == "":
			return step("kill again", Decision{Kind: DecisionKillWork, KillIntentID: "gone"})
		case steps[len(steps)-1] == "kill again":
			return step("finish", Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: report})
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	ks := knowledge.New(knowledge.NewMemoryStore())
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100, IntentBudget: 100_000,
		IntentTurns: 1, Lease: time.Minute, StagnationLimit: 5}, Deps{Graph: graph.New(graph.NewMemoryStore()),
		Queue: NewMemoryQueue(), Planner: planner, Workers: []Worker{worker}, Knowledge: ks})
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: "control", Target: "https://t.example", Goal: "g", Mode: "safe"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { // stand in for the wakes a live campaign gets
		for ctx.Err() == nil {
			eng.wakePlanner()
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := eng.Run(ctx, task); err != nil || ctx.Err() != nil {
		t.Fatalf("run: err=%v ctx=%v steps=%v corrections=%v", err, ctx.Err(), steps, corrections)
	}
	if got := strings.Join(steps, ","); got != "add,drop,kill,kill again,finish" {
		t.Fatalf("steps = %s, corrections = %v", got, corrections)
	}
	if len(corrections) != 1 || !strings.Contains(corrections[0], "is not running") {
		t.Errorf("corrections = %q, want only the kill of an idle pass refused", corrections)
	}
	snap, err := ks.Snapshot(context.Background(), task.ID)
	if err != nil || len(snap.Attempts) != 1 {
		t.Fatalf("attempts = %+v err=%v, want the dropped intent never to run", snap, err)
	}
	if a := snap.Attempts[0]; a.Valid || a.Failure == knowledge.FailureTarget || a.Summary != killError {
		t.Errorf("killed attempt: valid=%v failure=%s summary=%q", a.Valid, a.Failure, a.Summary)
	}
}
