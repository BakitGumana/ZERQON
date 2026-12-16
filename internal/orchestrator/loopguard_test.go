package orchestrator

// The loop guard's engine half: a worker's ActionPause journals a loop_pause
// event, holds the campaign (not just the intent), and the operator's two
// decisions do what they say. Resume replays the intent with the repeated
// call refused; Skip closes the intent as a dead end and lets the planner
// route around it.

import (
	"context"
	"sync"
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

// loopguardPlanner adds one goal-less intent, then finishes once every intent
// is done. A paused (pending) intent keeps it at DecisionNoop.
func loopguardPlanner(added *sync.Once) Planner {
	return PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		var fired bool
		added.Do(func() {
			fired = true
		})
		if fired {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the root", MaxTurns: 1,
			}}, nil
		}
		for _, in := range view.Intents {
			if in.State != core.IntentDone {
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	})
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

func TestLoopPauseHoldsCampaign(t *testing.T) {
	var added sync.Once
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionPause, Pause: loopPauseVerdict}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, loopguardPlanner(&added), worker)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	// The hold: engine paused, graph row paused, intent back to pending.
	waitFor(t, func() bool {
		return env.engine.Status() == core.TaskPaused &&
			findIntentByObjective(t, env, "probe the root") != nil &&
			findIntentByObjective(t, env, "probe the root").State == core.IntentPending
	})
	if task, err := env.engine.deps.Graph.Task(ctx, env.task.ID); err != nil || task.Status != core.TaskPaused {
		t.Fatalf("graph task status = %v err=%v", task, err)
	}

	// The verdict is journaled with the fingerprint the next pass refuses.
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

	// Skip closes the dead end and resumes the campaign.
	if !env.engine.SkipLoopIntent(ctx) {
		t.Fatal("SkipLoopIntent must report the intent it skipped")
	}
	in = findIntentByObjective(t, env, "probe the root")
	if in == nil || in.State != core.IntentDone || in.ResultSummary != "skipped by operator after a loop pause" {
		t.Fatalf("skipped intent = %+v", in)
	}
	// The skip emptied the queue, so the campaign ends instead of parking
	// workers in Claim with nothing to do.
	select {
	case <-env.engine.done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine never finished after the skip")
	}
	if env.engine.TerminalReason() != core.ReasonOperator {
		t.Fatalf("terminal reason after skip = %s", env.engine.TerminalReason())
	}
	if env.engine.SkipLoopIntent(ctx) {
		t.Fatal("a second skip has nothing to skip")
	}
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

// Resume replays the intent with the repeated call refused for the next pass.
func TestLoopResumeRefusesRepeatedCall(t *testing.T) {
	var added sync.Once
	var mu sync.Mutex
	var sawSkips [][]LoopPause
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		sawSkips = append(sawSkips, work.LoopSkips)
		mu.Unlock()
		if len(work.LoopSkips) == 0 {
			return Action{Kind: ActionPause, Pause: loopPauseVerdict}, nil
		}
		return Action{Kind: ActionFinish, Summary: "continued past the rut"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, loopguardPlanner(&added), worker)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	waitFor(t, func() bool { return env.engine.Status() == core.TaskPaused })

	env.engine.Resume()
	// The second pass can finish fast: running OR done means it got there.
	waitFor(t, func() bool {
		in := findIntentByObjective(t, env, "probe the root")
		st := env.engine.Status()
		return (st == core.TaskRunning || st == core.TaskDone) && in != nil && in.State == core.IntentDone
	})
	select {
	case <-env.engine.done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine never finished after the resume")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sawSkips) != 2 {
		t.Fatalf("passes = %d, want 2", len(sawSkips))
	}
	if len(sawSkips[0]) != 0 {
		t.Fatalf("first pass must run without skips: %+v", sawSkips[0])
	}
	if len(sawSkips[1]) != 1 || sawSkips[1][0].Fingerprint != "fp-1" || sawSkips[1][0].Tool != "http_probe" {
		t.Fatalf("resumed pass skips: %+v", sawSkips[1])
	}
}
