package orchestrator

// Observation scope + blindspot tests (Phase 3.1): scoped facts
// ride the body block, newer conclusive observations resolve older gaps,
// and the case file renders the survivors.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func scopedBody(text string, s *core.ObservationScope) string {
	raw, _ := json.Marshal(map[string]any{core.ScopeFactKey: s})
	return text + "\n" + string(raw)
}

// TestBlindspotsResolveAndSupersede pins the detector's core rule: walking
// newest first, a conclusive observation on a comparable scope resolves the
// older blind spot; a newer scoped line with its own untested list
// supersedes the older one; indeterminate scopes never resolve anything.
func TestBlindspotsResolveAndSupersede(t *testing.T) {
	now := time.Now().UTC()
	node := func(title, body string, age time.Duration) core.ExplorationNode {
		return core.ExplorationNode{Kind: core.NodeFact, Title: title, Body: body,
			CreatedAt: now.Add(-age)}
	}
	api := &core.ObservationScope{Host: "api.example", Path: "/v1/orders", Method: "GET",
		Actor: "anon", UntestedDimensions: []string{"POST method", "admin role"}}

	nodes := []core.ExplorationNode{
		// Oldest: the original blind spot.
		node("orders probed", scopedBody("probed GET /v1/orders", api), 3*time.Hour),
		// A different scope: stays open.
		node("login probed", scopedBody("probed /login", &core.ObservationScope{
			Host: "api.example", Path: "/login", Method: "POST", Actor: "anon",
			UntestedDimensions: []string{"lockout behavior"}}), 2*time.Hour),
		// Newer line for the SAME scope with fewer gaps: supersedes the old.
		node("orders again", scopedBody("retested", &core.ObservationScope{
			Host: "api.example", Path: "/v1/orders", Method: "GET", Actor: "anon",
			UntestedDimensions: []string{"admin role"}}), time.Hour),
		// The login scope, conclusively closed (no untested dims).
		node("login fully probed", scopedBody("all dims covered", &core.ObservationScope{
			Host: "api.example", Path: "/login", Method: "POST", Actor: "anon"}), 30*time.Minute),
	}
	gaps := blindspots(nodes)
	if len(gaps) != 1 {
		t.Fatalf("gaps = %d, want exactly the superseded orders line: %+v", len(gaps), gaps)
	}
	if gaps[0].Host != "api.example" || gaps[0].Path != "/v1/orders" {
		t.Fatalf("wrong gap survived: %+v", gaps[0])
	}
	if len(gaps[0].Untested) != 1 || gaps[0].Untested[0] != "admin role" {
		t.Fatalf("superseded untested list = %v, want [admin role]", gaps[0].Untested)
	}

	// A conclusive observation on the orders scope closes the last gap
	// (appended: the list stays chronological, the walk reads newest first).
	closed := append(append([]core.ExplorationNode{}, nodes...),
		node("orders done", scopedBody("admin covered", &core.ObservationScope{
			Host: "api.example", Path: "/v1/orders", Method: "GET", Actor: "anon"}), time.Minute))
	if gaps := blindspots(closed); len(gaps) != 0 {
		t.Fatalf("conclusive observation left gaps: %+v", gaps)
	}

	// Indeterminate scope (no host, no path): rendered, never resolved.
	indeterminate := []core.ExplorationNode{node("free note", scopedBody("x", &core.ObservationScope{
		UntestedDimensions: []string{"everything"}}), time.Hour)}
	if gaps := blindspots(indeterminate); len(gaps) != 1 || len(gaps[0].Untested) != 1 {
		t.Fatalf("indeterminate scope vanished: %+v", gaps)
	}
	// Plain facts without scopes are ignored entirely.
	plain := []core.ExplorationNode{node("plain", "just text, no block", time.Hour)}
	if gaps := blindspots(plain); len(gaps) != 0 {
		t.Fatalf("plain fact produced gaps: %+v", gaps)
	}
}

// TestApplyWriteRecordsScope is the e2e propagation: a worker's WriteFact
// with a Scope lands in the graph as the body block, and the engine's gap
// reader picks it up.
func TestApplyWriteRecordsScope(t *testing.T) {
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
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()
	in := &core.Intent{ID: "intent-scope", TaskID: env.task.ID, Objective: "probe"}

	err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteFact, Title: "orders surface probed",
		Body: "GET /v1/orders as anon returns 200",
		Scope: &core.ObservationScope{Host: "api.example", Path: "/v1/orders",
			Method: "get", Actor: "anon", UntestedDimensions: []string{"POST method", "admin role", "POST method"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	nodes, _ := env.store.ListNodes(ctx, env.task.ID)
	if len(nodes) != 1 {
		t.Fatalf("fact nodes = %d, want 1", len(nodes))
	}
	s, ok := scopeOf(nodes[0].Body)
	if !ok {
		t.Fatalf("scope block missing from body: %q", nodes[0].Body)
	}
	if s.Method != "GET" {
		t.Fatalf("method not normalized: %q", s.Method)
	}
	if len(s.UntestedDimensions) != 2 { // duplicate trimmed
		t.Fatalf("untested dims = %v, want deduped 2", s.UntestedDimensions)
	}

	// The gap reader sees it; a conclusive re-observation closes it.
	gaps := env.engine.observationGaps(ctx)
	if len(gaps) != 1 || gaps[0].Untested[0] != "POST method" {
		t.Fatalf("observation gaps = %+v", gaps)
	}
	if err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteFact, Title: "orders fully probed", Body: "all dims covered",
		Scope: &core.ObservationScope{Host: "api.example", Path: "/v1/orders", Method: "GET", Actor: "anon"},
	}); err != nil {
		t.Fatal(err)
	}
	if gaps := env.engine.observationGaps(ctx); len(gaps) != 0 {
		t.Fatalf("conclusive fact left gaps: %+v", gaps)
	}
}

// TestApplyWriteRefusesMalformedScope: a bad scope errors the write (the
// worker rewrites its fact plainly) - never a silent trim.
func TestApplyWriteRefusesMalformedScope(t *testing.T) {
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
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()
	in := &core.Intent{ID: "intent-scope2", TaskID: env.task.ID, Objective: "probe"}

	overlong := strings.Repeat("x", 200)
	err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteFact, Title: "bad", Body: "b",
		Scope: &core.ObservationScope{Host: overlong, UntestedDimensions: []string{"a"}},
	})
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("over-long host accepted: %v", err)
	}
	var dims []string
	for i := 0; i < core.ScopeMaxDimensions+1; i++ {
		dims = append(dims, string(rune('a'+i)))
	}
	err = env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteFact, Title: "bad", Body: "b",
		Scope: &core.ObservationScope{Host: "h", UntestedDimensions: dims},
	})
	if err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("over-broad dims accepted: %v", err)
	}
}

// TestPlannerCaseFileRendersObservationGaps pins the case-file section.
func TestPlannerCaseFileRendersObservationGaps(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Gaps: []ObservationGap{
			{Host: "api.example", Path: "/v1/orders", Method: "GET", Actor: "anon",
				Untested: []string{"POST method", "admin role"}},
			{Untested: []string{"everything"}},
		},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"OBSERVATION GAPS",
		"api.example /v1/orders [GET] as anon untested: POST method, admin role",
		"untested: everything",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	if !strings.Contains(plannerSystemPrompt, "OBSERVATION GAPS") {
		t.Error("planner system prompt does not explain observation gaps")
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "OBSERVATION GAPS") {
		t.Errorf("gap section rendered with no gaps:\n%s", plain)
	}
}
