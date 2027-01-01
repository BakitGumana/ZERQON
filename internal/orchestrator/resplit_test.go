package orchestrator

import (
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// An early finding spends its own trigger only: the plan is still revisited
// when every goal is proved.
func TestResplitAllProvedSurvivesAnEarlyFinding(t *testing.T) {
	view := &PlanView{
		Overview: &graph.Overview{Goals: []core.Goal{{ID: "g", Title: "t", Status: core.GoalOpen}}},
		Findings: []FindingBrief{{Title: "missing header", Severity: "low"}},
	}
	state := resplitState{}
	if got := state.trigger(view); got != resplitFirstFinding {
		t.Fatalf("first finding: trigger = %q", got)
	}
	state[resplitFirstFinding] = true
	if got := state.trigger(view); got != "" {
		t.Fatalf("goal still open: trigger = %q", got)
	}
	view.Goals[0].Status = core.GoalProved
	if got := state.trigger(view); got != resplitAllProved {
		t.Fatalf("all proved with a finding: trigger = %q", got)
	}
	state[resplitAllProved] = true
	if got := state.trigger(view); got != "" {
		t.Fatalf("both spent: trigger = %q", got)
	}
}

// A goal the canonical graph does not hold has no creation time to compare
// with, so the time check must fail closed.
func TestGoalEvidenceFailsClosedOnUnknownGoal(t *testing.T) {
	now := time.Now()
	snap := &knowledge.Snapshot{
		Evidence: []knowledge.Evidence{{ID: "ev", Trust: "tool", RecordedAt: now}},
		Attempts: []knowledge.Attempt{{ID: "a", GoalID: "g", EvidenceIDs: []string{"ev"}}},
	}
	if scoped, campaign, known := goalEvidence(snap, "g"); known || len(scoped) != 0 || campaign != 1 {
		t.Fatalf("unknown goal: scoped=%v campaign=%d known=%t", scoped, campaign, known)
	}
	snap.Goals = []knowledge.Goal{{ID: "g", CreatedAt: now.Add(-time.Minute)}}
	if scoped, _, known := goalEvidence(snap, "g"); !known || len(scoped) != 1 {
		t.Fatalf("recorded goal: scoped=%v known=%t", scoped, known)
	}
}
