package orchestrator

// The loop guard's engine half: a worker's ActionPause completes the intent
// as a FAILED dead end - journaled, traced, its call fingerprint remembered -
// and the PLANNER re-plans. A dead end never pauses the campaign and the
// operator is never asked to resume or skip.

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

var loopPauseVerdict = &LoopPause{
	Fingerprint: "fp-1",
	Tool:        "http_probe",
	Call:        "http_probe https://t.example/",
	Kind:        "repeat",
	Count:       3,
	Reason:      "returned the same output 3 times",
}

func findIntentByObjective(t *testing.T, env *testEnv, objective string) *core.Intent {
	t.Helper()
	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range intents {
		if intents[i].Objective == objective {
			return &intents[i]
		}
	}
	return nil
}

// containsTraceKind checks the intent's trace history for a kind.
func containsTraceKind(t *testing.T, env *testEnv, intentID, kind string) bool {
	t.Helper()
	traces, err := env.engine.deps.Graph.Traces(context.Background(), env.task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range traces {
		if tr.IntentID == intentID && tr.Kind == kind {
			return true
		}
	}
	return false
}

// TestLoopDeadEndFailsTheIntentForThePlanner: the guard trip ends the pass
// as a failed dead end; the journal carries the verdict; the campaign keeps
// running and the planner - never the operator - decides what comes next.
func TestLoopDeadEndFailsTheIntentForThePlanner(t *testing.T) {
	var added sync.Once
	var sawDeadEnd atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		fired := false
		added.Do(func() { fired = true })
		if fired {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the root", MaxTurns: 1,
			}}, nil
		}
		for _, in := range view.Recent {
			if in.State == core.IntentFailed && strings.HasPrefix(in.ResultSummary, "dead end:") {
				sawDeadEnd.Store(true)
			}
		}
		// Finish only once the dead end reached the journal AND nothing is
		// claimable: a dead-ended intent must never sit pending.
		if sawDeadEnd.Load() && view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionPause, Pause: loopPauseVerdict}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	// The dead end completes the intent: failed, with the verdict as the
	// summary the planner's journal renders.
	waitFor(t, func() bool {
		in := findIntentByObjective(t, env, "probe the root")
		return in != nil && in.State == core.IntentFailed &&
			strings.HasPrefix(in.ResultSummary, "dead end:")
	})
	if st := env.engine.Status(); st == core.TaskPaused {
		t.Fatal("a loop-guard dead end must never pause the campaign")
	}
	if task, err := env.engine.deps.Graph.Task(ctx, env.task.ID); err == nil && task.Status == core.TaskPaused {
		t.Fatalf("graph task status = %v, want anything but paused", task.Status)
	}

	// The verdict is journaled with the fingerprint later passes refuse.
	events, err := env.store.ListEvents(ctx, env.task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	var hit *core.TaskEvent
	for i := range events {
		if events[i].Kind == "loop_pause" {
			hit = &events[i]
		}
	}
	if hit == nil {
		t.Fatalf("no loop_pause event in %+v", events)
	}
	if hit.Payload["fingerprint"] != "fp-1" || hit.Payload["tool"] != "http_probe" || hit.Payload["intent_id"] == "" {
		t.Fatalf("event payload: %+v", hit.Payload)
	}
	in := findIntentByObjective(t, env, "probe the root")
	if !containsTraceKind(t, env, in.ID, "loop_pause") {
		t.Fatal("the intent's own history lacks the loop_pause trace")
	}

	// The planner saw the dead end and finished on its own - no operator
	// action ever happened.
	select {
	case <-env.engine.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the planner never got the dead end (engine did not finish)")
	}
	if !sawDeadEnd.Load() {
		t.Fatal("the planner's case file never carried the dead end")
	}
}

// TestLoopRefusedMemoryReachesTheReplan: after a dead end the planner
// re-queues the objective (a new pass), and that pass receives the refused
// fingerprint - the rut cannot be silently re-entered.
func TestLoopRefusedMemoryReachesTheReplan(t *testing.T) {
	var mu sync.Mutex
	var passes []string
	var skipSets [][]LoopPause
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		passes = append(passes, objectiveText(*work.Intent))
		skipSets = append(skipSets, append([]LoopPause(nil), work.LoopSkips...))
		mu.Unlock()
		if objectiveText(*work.Intent) == "probe the root" {
			return Action{Kind: ActionPause, Pause: loopPauseVerdict}, nil
		}
		return Action{Kind: ActionFinish, Summary: "took the new approach"}, nil
	})
	var added, replanned sync.Once
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		fired := false
		added.Do(func() { fired = true })
		if fired {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the root", MaxTurns: 1,
			}}, nil
		}
		dead := false
		for _, in := range view.Recent {
			if in.State == core.IntentFailed {
				dead = true
			}
			if objectiveText(in) == "pivot deeper" && in.State == core.IntentDone {
				// The re-planned pass finished: the story is complete.
				if view.Pending == 0 && view.Claimed == 0 {
					return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
				}
			}
		}
		if dead {
			fire := false
			replanned.Do(func() { fire = true })
			if fire {
				return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
					Objective: "pivot deeper", Approach: "a NEW approach", MaxTurns: 1,
				}}, nil
			}
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	select {
	case <-env.engine.done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine never finished after the replan")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(passes) != 2 || passes[0] != "probe the root" || passes[1] != "pivot deeper" {
		t.Fatalf("passes = %v, want [probe the root pivot deeper]", passes)
	}
	if len(skipSets[0]) != 0 {
		t.Fatalf("first pass must run without refusals: %+v", skipSets[0])
	}
	if len(skipSets[1]) != 1 || skipSets[1][0].Fingerprint != "fp-1" || skipSets[1][0].Tool != "http_probe" {
		t.Fatalf("re-planned pass refusals: %+v", skipSets[1])
	}
}
