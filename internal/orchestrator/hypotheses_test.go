package orchestrator

// Hypothesis ledger tests (Phase 4.1): the planner declares
// claims, the engine settles them at completion (done without a finding
// refutes, findings support, errors stay open), a refuted claim re-tested
// with the same approach gets a CORRECTION, and the fixation warnings fire
// on stuck patterns.

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
)

func TestSettleHypothesisRefutesOnFindinglessDone(t *testing.T) {
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	eng.deps.Graph = gs
	taskID := graph.NewID()
	intentID := graph.NewID()
	if err := gs.AddHypothesis(ctx, &core.Hypothesis{
		TaskID: taskID, IntentID: intentID,
		Statement: "the login form is injectable via id", Status: core.HypothesisOpen,
	}); err != nil {
		t.Fatal(err)
	}

	// Done without findings: REFUTED with the summary as evidence.
	eng.settleHypothesis(ctx, &core.Intent{ID: intentID, TaskID: taskID},
		core.IntentDone, "findings=0 steps=3 no injection observed")
	hs, _ := gs.Hypotheses(ctx, taskID)
	if len(hs) != 1 || hs[0].Status != core.HypothesisRefuted {
		t.Fatalf("hypothesis = %+v, want refuted", hs)
	}
	if !strings.Contains(hs[0].Evidence, "no injection observed") {
		t.Fatalf("falsification evidence missing: %q", hs[0].Evidence)
	}

	// A second settle does not touch a settled row.
	eng.settleHypothesis(ctx, &core.Intent{ID: intentID, TaskID: taskID},
		core.IntentDone, "findings=3 later pass")
	hs, _ = gs.Hypotheses(ctx, taskID)
	if hs[0].Status != core.HypothesisRefuted {
		t.Fatalf("settled row re-settled: %+v", hs[0])
	}
}

func TestSettleHypothesisSupportsAndLeavesErrorsOpen(t *testing.T) {
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	eng, _ := New(Config{})
	eng.deps.Graph = gs
	taskID := graph.NewID()
	supported := graph.NewID()
	open := graph.NewID()
	for _, id := range []string{supported, open} {
		if err := gs.AddHypothesis(ctx, &core.Hypothesis{
			TaskID: taskID, IntentID: id,
			Statement: "claim", Status: core.HypothesisOpen,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Done with a finding: SUPPORTED.
	eng.settleHypothesis(ctx, &core.Intent{ID: supported, TaskID: taskID},
		core.IntentDone, "findings=1 steps=4 admin token leaked")
	// Errored: stays open (inconclusive - the test never ran).
	eng.settleHypothesis(ctx, &core.Intent{ID: open, TaskID: taskID},
		core.IntentFailed, "sandbox exploded")
	hs, _ := gs.Hypotheses(ctx, taskID)
	for _, h := range hs {
		switch h.IntentID {
		case supported:
			if h.Status != core.HypothesisSupported {
				t.Fatalf("finding pass did not support: %+v", h)
			}
		case open:
			if h.Status != core.HypothesisOpen {
				t.Fatalf("errored pass settled the claim: %+v", h)
			}
		}
	}
}

// TestRecordHypothesisReopenCarriesStatement: a re-opened refuted claim
// creates a NEW open entry carrying the old statement (the refuted row
// stays as history).
func TestRecordHypothesisReopenCarriesStatement(t *testing.T) {
	ctx := context.Background()
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{}, noop, idle)
	if err := env.store.CreateTask(ctx, env.task); err != nil {
		t.Fatal(err)
	}
	old := graph.NewID()
	if err := env.engine.deps.Graph.AddHypothesis(ctx, &core.Hypothesis{
		ID: old, TaskID: env.task.ID, IntentID: graph.NewID(),
		Statement: "the login form is injectable", Status: core.HypothesisRefuted,
		Evidence: "findings=0 tested",
	}); err != nil {
		t.Fatal(err)
	}
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()
	if err := env.engine.addIntent(ctx, &PlanView{Overview: &graph.Overview{Task: env.task}},
		&core.Intent{TaskID: env.task.ID, Objective: "re-test login", HypothesisRef: old}); err != nil {
		t.Fatal(err)
	}
	hs, _ := env.engine.deps.Graph.Hypotheses(ctx, env.task.ID)
	if len(hs) != 2 {
		t.Fatalf("hypothesis rows = %d, want 2 (refuted history + new open)", len(hs))
	}
	var reopened *core.Hypothesis
	for i := range hs {
		if hs[i].Status == core.HypothesisOpen {
			reopened = &hs[i]
		}
	}
	if reopened == nil || reopened.Statement != "the login form is injectable" {
		t.Fatalf("reopened entry malformed: %+v", reopened)
	}
}

// TestPlannerRejectsFalsifiedSameApproach pins the CORRECTION: a refuted
// hypothesis re-tested with the same (or no) approach is rejected with the
// refutation named.
func TestPlannerRejectsFalsifiedSameApproach(t *testing.T) {
	refuted := core.Hypothesis{ID: "hyp-1234", IntentID: "intent-dead",
		Statement: "the login form is injectable", Status: core.HypothesisRefuted,
		Evidence: "findings=0 tested"}
	view := &PlanView{
		TokensLeft: 100_000,
		Overview:   &graph.Overview{Hypotheses: []core.Hypothesis{refuted}},
		Recent: []core.Intent{{
			ID: "intent-dead", Objective: "prove sqli", Approach: "union dump",
			State: core.IntentDone,
		}},
	}
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove sqli","approach":"union dump","hypothesis_ref":"hyp-1234"}],"reason":"retry"}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || p.correction == "" {
		t.Fatalf("refuted same-approach re-test accepted: %+v correction=%q", d, p.correction)
	}
	if !strings.Contains(p.correction, "REFUTED") || !strings.Contains(p.correction, "NEW approach") {
		t.Fatalf("correction missing the falsification: %q", p.correction)
	}

	// A NEW approach passes and lands as a fresh open claim.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove sqli","approach":"error-based via order by","hypothesis_ref":"hyp-1234"}],"reason":"new angle"}`,
	}}}
	d2, err := p2.Decide(context.Background(), view)
	if err != nil || d2.Kind != DecisionAddIntent || len(d2.Intents) != 1 {
		t.Fatalf("new-approach re-test rejected: %+v err=%v correction=%q", d2, err, p2.correction)
	}
	if d2.Intents[0].HypothesisRef != "hyp-1234" {
		t.Fatalf("hypothesis_ref lost: %+v", d2.Intents[0])
	}
}

func TestFixationWarnings(t *testing.T) {
	rep := func(n int) []core.Intent {
		var out []core.Intent
		for i := 0; i < n; i++ {
			out = append(out, core.Intent{Objective: IntentObjective(IntentKindExploit, "prove sqli on login")})
		}
		return out
	}
	// Single-route fixation: 3 passes on one objective.
	w := fixationWarnings(rep(3), nil)
	if len(w) != 1 || !strings.Contains(w[0], "single-route fixation") {
		t.Fatalf("single-route fixation missed: %v", w)
	}
	// Shallow switching: 5 one-shot objectives.
	var shallow []core.Intent
	for _, o := range []string{"a", "b", "c", "d", "e"} {
		shallow = append(shallow, core.Intent{Objective: IntentObjective(IntentKindExploit, o)})
	}
	w = fixationWarnings(shallow, nil)
	if len(w) != 1 || !strings.Contains(w[0], "shallow switching") {
		t.Fatalf("shallow switching missed: %v", w)
	}
	// The queue and the journal list the same finished passes: two passes on
	// one objective are two, not four.
	twice := rep(2)
	twice[0].ID, twice[1].ID = "i1", "i2"
	if w := fixationWarnings(twice, twice); len(w) != 0 {
		t.Fatalf("passes counted twice: %v", w)
	}
	// A first batch that is still queued or running is not abandoned work.
	for i := range shallow {
		shallow[i].State = core.IntentPending
	}
	if w := fixationWarnings(nil, shallow); len(w) != 0 {
		t.Fatalf("live work called abandoned: %v", w)
	}
	// Healthy history: no warnings.
	healthy := []core.Intent{
		{Objective: IntentObjective(IntentKindExploit, "prove sqli on login")},
		{Objective: IntentObjective(IntentKindExploit, "prove sqli on login")},
		{Objective: IntentObjective(IntentKindExploit, "map the api")},
		{Objective: IntentObjective(IntentKindExploit, "map the api")},
	}
	if w := fixationWarnings(healthy, nil); len(w) != 0 {
		t.Fatalf("healthy history warned: %v", w)
	}
}

func TestCaseFileRendersHypotheses(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Overview: &graph.Overview{Hypotheses: []core.Hypothesis{
			{ID: "h2", Statement: "admin panel accessible", Status: core.HypothesisOpen},
			{ID: "h1", Statement: "sqli via id", Status: core.HypothesisRefuted,
				Evidence: "findings=0 tested"},
		}},
		Fixations: []string{"single-route fixation: 3 passes targeted the same objective"},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"HYPOTHESES", "[open] admin panel accessible",
		"REFUTED claims", "[refuted] sqli via id", "findings=0 tested",
		"FIXATION WARNINGS", "single-route fixation",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	if !strings.Contains(plannerSystemPrompt, "HYPOTHESES") {
		t.Error("planner prompt does not explain the hypothesis ledger")
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "HYPOTHESES") || strings.Contains(plain, "FIXATION WARNINGS") {
		t.Errorf("sections rendered with empty inputs:\n%s", plain)
	}
}
