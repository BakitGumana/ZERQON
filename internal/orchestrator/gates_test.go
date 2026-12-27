package orchestrator

// Gate constant tests (Phase 4.2): a worker records an immutable
// route fact; a planner intent targeting the gated route is refused with
// the fact id named unless it cites gate_ref; the case file renders the
// gates.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

func gateFactBody(g *Gate) string {
	raw, _ := json.Marshal(map[string]any{gateKey: g})
	return "worker observed the block\n" + string(raw)
}

func TestApplyWriteGateRecordsFact(t *testing.T) {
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
	in := &core.Intent{ID: "intent-gate", TaskID: env.task.ID, Objective: "probe"}

	if err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteGate, Body: "WAF dropped every payload",
		Gate: &Gate{Host: "App.Example", Path: "admin/login", Reason: "WAF blocks all injection payloads"},
	}); err != nil {
		t.Fatal(err)
	}
	// Malformed: refused.
	if err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteGate, Gate: &Gate{Path: "/x"},
	}); err == nil {
		t.Fatal("gate without a reason accepted")
	}

	nodes, _ := env.store.ListNodes(ctx, env.task.ID)
	if len(nodes) != 1 {
		t.Fatalf("gate facts = %d, want 1", len(nodes))
	}
	if !strings.HasPrefix(nodes[0].Title, "Gate: app.example/admin/login") {
		t.Fatalf("gate title malformed: %q", nodes[0].Title)
	}
	g, ok := gateOf(nodes[0].Body)
	if !ok || g.Path != "/admin/login" || g.Host != "app.example" {
		t.Fatalf("gate block malformed: %+v (ok=%v)", g, ok)
	}
}

// TestPlannerGateRefusal pins the validation: an intent targeting a gated
// route is refused with the fact id; citing gate_ref passes; unrelated
// objectives pass.
func TestPlannerGateRefusal(t *testing.T) {
	gateNode := core.ExplorationNode{
		ID: "gate-1", Kind: core.NodeFact,
		Title: "Gate: app.example/admin/login - WAF blocks",
		Body:  gateFactBody(&Gate{Host: "app.example", Path: "/admin/login", Reason: "WAF blocks all injection payloads"}),
	}
	view := &PlanView{
		TokensLeft: 100_000,
		Overview: &graph.Overview{Task: &core.Task{Target: "https://app.example"},
			Nodes: []core.ExplorationNode{gateNode}},
	}
	reply := func(objective, gateRef string) string {
		return `{"action":"add_intents","intents":[{"kind":"exploit","objective":"` + objective +
			`","approach":"fresh angle","gate_ref":"` + gateRef + `"}],"reason":"r"}`
	}

	// Targeting the gated route without citing: refused, fact id named.
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{reply("sqli on /admin/login", "")}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || p.correction == "" {
		t.Fatalf("gated route accepted without a citation: %+v correction=%q", d, p.correction)
	}
	if !strings.Contains(p.correction, "GATED") || !strings.Contains(p.correction, "gate-1") {
		t.Fatalf("correction missing the gate fact id: %q", p.correction)
	}

	// Citing the gate: passes.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{reply("sqli on /admin/login", "gate-1")}}}
	d2, err := p2.Decide(context.Background(), view)
	if err != nil || d2.Kind != DecisionAddIntent || len(d2.Intents) != 1 {
		t.Fatalf("cited gate intent rejected: %+v err=%v correction=%q", d2, err, p2.correction)
	}
	if d2.Intents[0].GateRef != "gate-1" {
		t.Fatalf("gate_ref lost: %+v", d2.Intents[0])
	}

	// An unrelated objective passes untouched.
	p3 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{reply("map the api surface", "")}}}
	d3, err := p3.Decide(context.Background(), view)
	if err != nil || d3.Kind != DecisionAddIntent {
		t.Fatalf("unrelated objective refused: %+v err=%v", d3, err)
	}
}

func TestCaseFileRendersGates(t *testing.T) {
	gateNode := core.ExplorationNode{
		ID: "gate-1", Kind: core.NodeFact,
		Title: "Gate: app.example/admin - auth required",
		Body:  gateFactBody(&Gate{Host: "app.example", Path: "/admin", Reason: "auth required (401 on every probe)"}),
	}
	view := &PlanView{
		TokensLeft: 100_000,
		Overview:   &graph.Overview{Nodes: []core.ExplorationNode{gateNode}},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"GATES (immutable route facts",
		"app.example/admin", "auth required", "gate_ref: gate-1",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	if !strings.Contains(plannerSystemPrompt, "GATES") {
		t.Error("planner prompt does not explain gates")
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "GATES (") {
		t.Errorf("gates section rendered with no facts:\n%s", plain)
	}
}
