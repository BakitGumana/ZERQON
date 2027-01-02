package orchestrator

// C3/C7 tests: the routed continuation fires only when work is advancing
// on a quiet delta (material change forces full depth), the compact case
// file keeps the frame and drops the heavy sections, and the per-goal
// spend cap is binding until justified in one line.

import (
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func cadenceView() *PlanView {
	return &PlanView{
		TokensLeft: 100_000, Strict: true,
		Claimed: 1,
		Intents: []core.Intent{{ID: "in_1", Objective: "[exploit] running", State: core.IntentClaimed}},
		Knowledge: &knowledge.Snapshot{
			Attempts: []knowledge.Attempt{
				{ID: "att_1", Objective: "[exploit] running", State: knowledge.AttemptRunning},
			},
		},
	}
}

func TestRoutedContinuationQuietDelta(t *testing.T) {
	if !routedContinuation(cadenceView()) {
		t.Fatal("work claimed + quiet delta = routed continuation")
	}
	// No work advancing: the planner re-derives at full depth.
	v := cadenceView()
	v.Claimed, v.Pending = 0, 0
	if routedContinuation(v) {
		t.Fatal("nothing queued or in flight must not route")
	}
	// The journal moved: full depth.
	v = cadenceView()
	v.Recent = []core.Intent{{Objective: "finished intent", State: core.IntentDone}}
	if routedContinuation(v) {
		t.Fatal("a finished intent since the last wake must force full depth")
	}
	// Findings on the table: full depth.
	v = cadenceView()
	v.Findings = []FindingBrief{{Title: "new IDOR"}}
	if routedContinuation(v) {
		t.Fatal("findings must force full depth")
	}
	// Every re-plan trigger forces full depth.
	v = cadenceView()
	v.Correction = "your reply was refused"
	if routedContinuation(v) {
		t.Fatal("a correction must force full depth")
	}
	v = cadenceView()
	v.FinishBounced = true
	if routedContinuation(v) {
		t.Fatal("a bounced finish must force full depth")
	}
	v = cadenceView()
	v.Stalled = true
	if routedContinuation(v) {
		t.Fatal("a stall warning must force full depth")
	}
	v = cadenceView()
	v.FinalReview = true
	if routedContinuation(v) {
		t.Fatal("a final review must force full depth")
	}
	v = cadenceView()
	v.WrapUp = true
	if routedContinuation(v) {
		t.Fatal("wrap-up must force full depth")
	}
	// Non-strict campaigns keep the full shape.
	v = cadenceView()
	v.Strict = false
	if routedContinuation(v) {
		t.Fatal("the concurrent mode re-derives by design")
	}
}

func TestCompactCaseFileKeepsFrameDropsHeavy(t *testing.T) {
	view := cadenceView()
	sections := (&LLMPlanner{}).caseFileSections(view)
	full := plannerCaseFile(view)
	compact, _ := plannerCaseFileBudgeted(view, defaultCaseBudget, true)

	// The router banner opens the compact file; the full file has none.
	if !strings.Contains(compact, "ROUTED CONTINUATION") {
		t.Fatalf("compact case file missing the router banner:\n%.300s", compact)
	}
	if strings.Contains(full, "ROUTED CONTINUATION") {
		t.Fatal("the full case file must not carry the router banner")
	}
	// Heavy sections drop; the frame stays.
	if strings.Contains(compact, "PINNED EVIDENCE") && strings.Contains(full, "PINNED EVIDENCE") {
		t.Fatal("compact must drop pinned evidence when the full file has it")
	}
	for _, want := range []string{"TASK GOAL", "TODOLIST"} {
		if !strings.Contains(compact, want) {
			t.Fatalf("compact case file missing %q:\n%.400s", want, compact)
		}
	}
	_ = sections
	// The compact file is materially smaller than the full one.
	if len(compact) >= len(full) {
		t.Fatalf("compact (%d chars) must be smaller than full (%d chars)", len(compact), len(full))
	}
}

func TestGoalSpendCapBinding(t *testing.T) {
	// Two productive goals at 10k median; a dead goal at 40k (4x) with
	// zero learning: capped.
	view := &PlanView{Strict: true, GoalYield: []GoalYield{
		{GoalID: "g1", Title: "productive one", Tokens: 10_000, Learned: 1},
		{GoalID: "g2", Title: "productive two", Tokens: 12_000, Learned: 2},
		{GoalID: "g3", Title: "dead goal", Tokens: 40_000, Learned: 0},
	}}
	if refusal := goalSpendCapRefusal(view, "g3", ""); refusal == "" {
		t.Fatal("a dead goal at 4x the productive median must be capped")
	}
	// One justified line lets it through.
	if refusal := goalSpendCapRefusal(view, "g3", "new credential found on this goal's host"); refusal != "" {
		t.Fatalf("a justified line must pass the cap: %s", refusal)
	}
	// A producing goal is never capped, whatever it spends.
	if refusal := goalSpendCapRefusal(view, "g2", ""); refusal != "" {
		t.Fatalf("a learning goal must not be capped: %s", refusal)
	}
	// Below the cap multiple: no refusal.
	view.GoalYield[2].Tokens = 15_000
	if refusal := goalSpendCapRefusal(view, "g3", ""); refusal != "" {
		t.Fatalf("1.5x the median is not a dead-goal signal: %s", refusal)
	}
}

func TestDoneWhenRendersInTodolist(t *testing.T) {
	out := plannerCaseFile(&PlanView{
		TokensLeft: 100_000,
		Overview: &graph.Overview{Goals: []core.Goal{{
			ID: "g1", Title: "hold an admin session",
			Body:     "keep a session past the auth check",
			DoneWhen: "a session survives re-auth and reads another user's record",
			Status:   core.GoalOpen,
		}}},
	})
	if !strings.Contains(out, "DONE WHEN: a session survives re-auth") {
		t.Fatalf("done_when missing from the todolist:\n%s", out)
	}
}
