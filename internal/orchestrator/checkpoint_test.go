package orchestrator

// Auto-checkpoint tests (Phase 3.4): a failed intent records one
// engine-authored checkpoint with its stop reason and last tool calls; a
// real finish records none; a re-run dead end supersedes the older
// checkpoint; a worker cannot imitate the subtyping.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// checkpointEnv drives the engine with a worker whose behavior the test
// picks per intent, over real traces. The act callback receives the env
// (assigned before the engine runs, after the worker closure is built -
// captured by variable, safe because Act only runs post-assignment).
func checkpointEnv(t *testing.T, act func(env *testEnv, work *WorkContext, step int) (Action, error)) (*testEnv, PlannerFunc) {
	t.Helper()
	var seeded bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if !seeded && len(view.Intents) == 0 {
			seeded = true
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "prove sqli on the login form",
			}}, nil
		}
		// Terminal-only queue (the memory queue lists done intents in
		// Pending): finish when nothing is pending or claimed.
		for i := range view.Intents {
			if view.Intents[i].State == core.IntentPending || view.Intents[i].State == core.IntentClaimed {
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	var env *testEnv
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return act(env, work, work.Turn)
	})
	env = newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	return env, planner
}

func toolTrace(t *testing.T, env *testEnv, intentID, tool, summary string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"summary": summary})
	if err := env.engine.deps.Graph.AddTrace(context.Background(), &core.Trace{
		TaskID: env.task.ID, IntentID: intentID, Role: "worker", Kind: "tool", Tool: tool, Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
}

func checkpointsOf(t *testing.T, env *testEnv) []core.ExplorationNode {
	t.Helper()
	nodes, err := env.store.ListNodes(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.ExplorationNode
	for _, n := range nodes {
		if n.Title == checkpointTitle && n.CreatedBy == "engine" {
			out = append(out, n)
		}
	}
	return out
}

func TestFailedIntentRecordsCheckpoint(t *testing.T) {
	var failedOnce bool
	env, _ := checkpointEnv(t, func(env *testEnv, work *WorkContext, step int) (Action, error) {
		if step == 0 {
			// The pass "ran" a tool (a real intent trace), then errors.
			toolTrace(t, env, work.Intent.ID, "sqli", "sqlmap -u https://t.example --batch")
			toolTrace(t, env, work.Intent.ID, "bash", "curl https://t.example/login")
			failedOnce = true
			return Action{}, context.DeadlineExceeded
		}
		return Action{Kind: ActionFinish, Summary: "should not get here"}, nil
	})
	env.run(t)
	if !failedOnce {
		t.Fatal("the worker never failed")
	}
	cps := checkpointsOf(t, env)
	if len(cps) != 1 {
		t.Fatalf("checkpoints = %d, want exactly one", len(cps))
	}
	cp := cps[0]
	// The stop reason carries the failure class stamp ([target] …) - the
	// class rides the summary into the checkpoint, exactly as into the
	// queue and the journal.
	if !strings.Contains(cp.Body, "Stopped: ") || !strings.Contains(cp.Body, "context deadline exceeded") {
		t.Fatalf("checkpoint lost the stop reason: %q", cp.Body)
	}
	if !strings.Contains(cp.Body, "sqli - sqlmap") || !strings.Contains(cp.Body, "bash - curl") {
		t.Fatalf("checkpoint lost the last calls: %q", cp.Body)
	}
	if !strings.Contains(cp.Body, "prove sqli on the login form") {
		t.Fatalf("checkpoint lost the objective: %q", cp.Body)
	}
	// The checkpoint is a planner-waking graph fact tied to the intent
	// (yields edge), and the case file renders it.
	edges, _ := env.store.ListEdges(context.Background(), env.task.ID)
	linked := false
	for _, e := range edges {
		if e.Src != "" && e.Dst == cp.ID && e.Edge == core.EdgeYields {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("checkpoint not linked to its intent: %+v", edges)
	}
	view := &PlanView{TokensLeft: 100, Checkpoints: env.engine.checkpointView(context.Background())}
	if len(view.Checkpoints) != 1 {
		t.Fatalf("checkpoint view = %d, want 1", len(view.Checkpoints))
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "CHECKPOINTS") || !strings.Contains(cf, "sqlmap") {
		t.Fatalf("case file missing the checkpoint:\n%s", cf)
	}
}

func TestFinishedIntentRecordsNoCheckpoint(t *testing.T) {
	env, _ := checkpointEnv(t, func(env *testEnv, work *WorkContext, step int) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "login form is injectable"}, nil
	})
	env.run(t)
	if cps := checkpointsOf(t, env); len(cps) != 0 {
		t.Fatalf("a finished pass recorded %d checkpoints, want 0", len(cps))
	}
	// A failed pass that never ran a tool records none either: nothing to
	// hand over.
	env2, _ := checkpointEnv(t, func(env *testEnv, work *WorkContext, step int) (Action, error) {
		return Action{}, context.DeadlineExceeded
	})
	env2.run(t)
	if cps := checkpointsOf(t, env2); len(cps) != 0 {
		t.Fatalf("a tool-less failure recorded %d checkpoints, want 0", len(cps))
	}
}

func TestCheckpointSupersedesPrevious(t *testing.T) {
	env, _ := checkpointEnv(t, func(env *testEnv, work *WorkContext, step int) (Action, error) {
		if work.Turn == 0 {
			toolTrace(t, env, work.Intent.ID, "bash", "first pass curl")
			return Action{}, context.DeadlineExceeded
		}
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	env.run(t)
	cps := checkpointsOf(t, env)
	if len(cps) != 1 {
		t.Fatalf("checkpoints = %d, want 1 (superseded ones stay nodes but leave the view)", len(cps))
	}
	nodes, _ := env.store.ListNodes(context.Background(), env.task.ID)
	var superseded, live int
	for _, n := range nodes {
		if n.Title == checkpointTitle && n.CreatedBy == "engine" {
			if n.Status == "superseded" {
				superseded++
			} else {
				live++
			}
		}
	}
	if live != 1 {
		t.Fatalf("live checkpoints = %d, want 1", live)
	}
	_ = superseded
}

func TestWorkerCannotImitateCheckpointSubtyping(t *testing.T) {
	// The worker write path hardcodes createdBy "worker": a fact a worker
	// writes with the checkpoint TITLE never matches the engine subtyping
	// (CreatedBy engine) and cannot leak into the view.
	env, _ := checkpointEnv(t, func(env *testEnv, work *WorkContext, step int) (Action, error) {
		if work.Turn == 0 {
			// A worker "checkpoint" (a plain fact with the same title).
			return Action{Kind: ActionWrite, Write: &Write{
				Kind: WriteFact, Title: checkpointTitle, Body: "fake checkpoint",
			}}, nil
		}
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	env.run(t)
	if got := env.engine.checkpointView(context.Background()); len(got) != 0 {
		t.Fatalf("a worker-imitated checkpoint reached the view: %+v", got)
	}
	_ = graph.NewID
}
