package orchestrator

// The planner's per-intent approach: every intent carries the plan for HOW
// the worker should pursue it, a dead-end pass forces the planner to
// re-plan (same objective, NEW approach), the re-plan passes the dedupe
// gates, and the worker's briefing sees the new plan.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// approachPlanner plans one objective with approach A1. When A1 comes back
// failed, it re-plans the SAME objective with approach A2 - the dead-end
// replan the engine must allow - and finishes once both intents are
// terminal. This mirrors the LLM planner's instructed behavior: the re-plan
// keys on the view state (A1 terminal), never on call order.
func approachPlanner(added *sync.Once) Planner {
	return PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		first := false
		added.Do(func() { first = true })
		if first {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{{
				Objective: IntentObjective(IntentKindExploit, "prove exposure"),
				Approach:  "A1: try the import form",
			}}, Reason: "first approach"}, nil
		}
		terminal := 0
		for _, in := range view.Intents {
			if in.State == core.IntentDone || in.State == core.IntentFailed {
				terminal++
			}
		}
		if terminal == 0 {
			return Decision{Kind: DecisionNoop}, nil // A1 still running
		}
		if terminal == 1 {
			// The journal shows A1 failed; the planner changes HOW, not
			// WHAT. Proposed once: while A2 is queued/running the planner
			// waits (the engine's gate would refuse a repeat anyway - this
			// mirrors the instructed "never repeat kind+objective+approach").
			for _, in := range view.Intents {
				if in.Approach == "A2: try the api's page parameter" {
					return Decision{Kind: DecisionNoop}, nil
				}
			}
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{{
				Objective: IntentObjective(IntentKindExploit, "prove exposure"),
				Approach:  "A2: try the api's page parameter",
			}}, Reason: "dead-end replan"}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	})
}

// TestDeadEndApproachIsReplanned pins the full loop: the worker runs A1, it
// dies; the planner re-plans the same objective with A2; the gate lets the
// re-plan through (the objective alone is NOT a duplicate key); the worker
// runs A2 and succeeds. Both passes ran exactly once and each saw its own
// approach in the WorkContext.
func TestDeadEndApproachIsReplanned(t *testing.T) {
	var (
		added    sync.Once
		mu       sync.Mutex
		approach []string
	)
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		approach = append(approach, work.Intent.Approach)
		seen := append([]string(nil), approach...)
		mu.Unlock()
		if len(seen) == 1 {
			// A1 is the dead end: the pass fails honestly (a target-class
			// failure - the engine must NOT retry it, the planner re-plans).
			return Action{}, errors.New("dead end: the import form is gone")
		}
		return Action{Kind: ActionFinish, Summary: "A2 proved it"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, Lease: time.Minute}, approachPlanner(&added), worker)
	env.run(t)

	mu.Lock()
	defer mu.Unlock()
	if len(approach) != 2 {
		t.Fatalf("passes = %d, want 2 (A1 dead end, A2 re-plan): %v", len(approach), approach)
	}
	if approach[0] != "A1: try the import form" || approach[1] != "A2: try the api's page parameter" {
		t.Fatalf("approaches seen by the worker = %v, want A1 then A2", approach)
	}
	if got := env.engine.TerminalReason(); got != core.ReasonNoIntents {
		t.Fatalf("terminal reason = %s, want no_intents", got)
	}

	// Both intents are terminal in the queue: the dead end failed, the
	// re-plan done - a dead-end summary must not read as success.
	ctx := context.Background()
	all, err := env.queue.Pending(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[core.IntentState]int{}
	for _, in := range all {
		states[in.State]++
		if in.Approach == "" {
			t.Errorf("intent %q carries no approach", in.Objective)
		}
	}
	if states[core.IntentFailed] != 1 || states[core.IntentDone] != 1 {
		t.Fatalf("intent states = %v, want 1 failed (A1) + 1 done (A2)", states)
	}

	// The exploration nodes carry the approaches verbatim (the Surface's
	// intent detail), and both are visible on the work lane.
	nodes, err := env.engine.deps.Graph.Nodes(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]bool{}
	for _, n := range nodes {
		if n.Kind == core.NodeIntent && strings.TrimSpace(n.Body) != "" {
			bodies[n.Body] = true
		}
	}
	if !bodies["A1: try the import form"] || !bodies["A2: try the api's page parameter"] {
		t.Fatalf("intent node bodies = %v, want both approaches on the graph", bodies)
	}
}

// TestPlannerApproachRidesTheDecision pins the LLM planner's parsing: the
// model's approach field reaches the Decision's intents, and the batch
// dedupe keys on objective+approach - the same objective with a NEW
// approach passes, the dead one repeats are dropped.
func TestPlannerApproachRidesTheDecision(t *testing.T) {
	const reply = `{"action":"add_intents","intents":[` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A1: try the import form"},` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A2: try the api's page parameter"},` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A1: try the import form"}],` +
		`"reason":"first attempt plus a backup plan"}`
	model := &scriptedPlannerModel{replies: []string{reply}}
	p := &LLMPlanner{Model: model}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent {
		t.Fatalf("decision = %v, want add_intents", d.Kind)
	}
	// A1, then A2 (same objective, different approach passes); the third
	// is a duplicate of the first and is dropped.
	var approaches []string
	for _, in := range d.Intents {
		approaches = append(approaches, in.Approach)
	}
	if len(approaches) != 2 || approaches[0] != "A1: try the import form" || approaches[1] != "A2: try the api's page parameter" {
		t.Fatalf("approaches = %v, want [A1 A2] with the duplicate dropped", approaches)
	}
}

// TestPlannerCaseFileListsDeadEnds pins the case file's memory: a failed
// pass renders its approach in the JOURNAL and under the DEAD-ENDS warning,
// so the next decision re-plans instead of repeating it.
func TestPlannerCaseFileListsDeadEnds(t *testing.T) {
	view := &PlanView{
		Recent: []core.Intent{{
			Objective:     IntentObjective(IntentKindExploit, "prove exposure"),
			Approach:      "A1: try the import form",
			State:         core.IntentFailed,
			ResultSummary: "404, the form is gone",
		}},
	}
	caseFile := plannerCaseFile(view)
	for _, want := range []string{
		"approach: A1: try the import form",
		"DEAD ENDS",
		"dead approach: A1: try the import form",
	} {
		if !strings.Contains(caseFile, want) {
			t.Errorf("case file lacks %q:\n%s", want, caseFile)
		}
	}
}
