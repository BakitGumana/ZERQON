package orchestrator

// M1 tests: the coverage cell is the intent's canonical placement. The
// structured dimensions (surface/question/technique/payload/auth) ARE the
// cell coordinates - an intent placed on an OCCUPIED cell is refused
// without a new premise, whatever the prose says. And the frontier's
// auth-state dimension participates: the same surface under two auth
// contexts is two cells, not one covered twice.

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func matrixView() *PlanView {
	return &PlanView{
		TokensLeft: 100_000, Strict: true,
		Knowledge: &knowledge.Snapshot{
			Attempts: []knowledge.Attempt{
				{ID: "att_occ", Objective: "[exploit] test /api/users", Host: "app.example.test",
					Surface: "/api/users", Question: "is /api/users IDOR-able",
					Technique: "auth_matrix", AuthContext: "anonymous",
					State: knowledge.AttemptCompleted, Valid: true, Result: knowledge.ResultNoSignal},
			},
		},
	}
}

func TestOccupiedCellRefusedWhateverTheProse(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"check the users endpoint again with different words entirely","host":"app.example.test","approach":"a completely different sentence describing the same coordinates","expected":"access denied","evidence_expectation":"http_exchange","surface":"/api/users","question":"is /api/users IDOR-able","technique":"auth_matrix","auth_context":"anonymous"}]}`,
	}}}
	d, err := p.Decide(context.Background(), matrixView())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "OCCUPIED cell") {
		t.Fatalf("an occupied cell must be refused whatever the prose: %+v", d)
	}
	// A declared changed_because routes to the premise gate - a justified
	// revisit is allowed.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"recheck after the patch","host":"app.example.test","approach":"quote probe","expected":"access denied","evidence_expectation":"http_exchange","surface":"/api/users","question":"is /api/users IDOR-able","technique":"auth_matrix","auth_context":"anonymous","changed_because":"the endpoint was patched - verify the fix"}]}`,
	}}}
	d2, err := p2.Decide(context.Background(), matrixView())
	if err != nil {
		t.Fatal(err)
	}
	if d2.Kind != DecisionAddIntent {
		t.Fatalf("a justified revisit must pass the placement gate: %+v", d2)
	}
}

func TestOccupiedCellDifferentDimensionsPass(t *testing.T) {
	// A different auth context is a DIFFERENT cell: anonymous is covered,
	// as-admin is unoccupied.
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"IDOR as the admin principal","host":"app.example.test","approach":"admin session id swap","expected":"cross-tenant record","evidence_expectation":"http_exchange","surface":"/api/users","question":"is /api/users IDOR-able as admin","technique":"auth_matrix","auth_context":"admin"}]}`,
	}}}
	d, err := p.Decide(context.Background(), matrixView())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || d.Intent == nil {
		t.Fatalf("a different auth state is a different cell: %+v", d)
	}
}

func TestFrontierAuthDimensionSplitsCells(t *testing.T) {
	f := NewFrontier()
	anon := &core.Intent{Objective: "[exploit] IDOR on /api/users", Host: "app.example.test", AuthContext: "anonymous"}
	admin := &core.Intent{Objective: "[exploit] IDOR on /api/users", Host: "app.example.test", AuthContext: "admin"}
	f.SeedFromIntent(anon, "app.example.test")
	f.SeedFromIntent(admin, "app.example.test")
	// Covering the anonymous cell must NOT close the admin one: the seed
	// keys on the auth-aware key.
	f.mu.Lock()
	key := frontierKeyAuth("app.example.test", classifyMechanism(anon.Objective), anon.Objective, "anonymous")
	if cell := f.cells[key]; cell != nil {
		cell.State = CellCovered
		cell.Outcome = "no signal"
	}
	f.mu.Unlock()
	open := f.TopUncovered()
	if len(open) != 1 || open[0].Auth != "admin" {
		t.Fatalf("the admin auth-state cell must stay open: %+v", open)
	}
}
