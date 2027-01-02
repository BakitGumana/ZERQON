package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// proofSink accepts or refuses the proof of every report.
type proofSink struct{ verified bool }

func (s proofSink) Report(context.Context, *core.Intent, *FindingReport) (string, bool, error) {
	return "find-1", s.verified, nil
}

// runOnePass runs a campaign of one pass and returns what it recorded.
func runOnePass(t *testing.T, id string, in *core.Intent, sink FindingSink, act WorkerFunc) *knowledge.Snapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sent := false
	planner := PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if view.Pending+view.Claimed > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		if !sent {
			sent = true
			return Decision{Kind: DecisionAddIntent, Intent: in}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
	})
	eng := strictEng(t, Config{TaskTurns: 100, IntentTurns: 5, StagnationLimit: 5}, planner, act)
	eng.deps.Findings = sink
	if err := eng.Run(ctx, &core.Task{ID: id, Target: "https://a.test", Goal: "g"}); err != nil {
		t.Fatal(err)
	}
	snap, err := eng.deps.Knowledge.Snapshot(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Coverage) != 1 || len(snap.Attempts) != 1 {
		t.Fatalf("%d cells, %d attempts; want one each", len(snap.Coverage), len(snap.Attempts))
	}
	return snap
}

func TestVerifiedFindingConfirmsItsCell(t *testing.T) {
	for name, tc := range map[string]struct {
		title    string
		verified bool
		want     knowledge.CoverageState
	}{
		"verified":      {"SQL injection in q", true, knowledge.CoverageConfirmed},
		"only reported": {"SQL injection in q", false, knowledge.CoverageSignal},
		"other issue":   {"CORS reflects any origin", true, knowledge.CoverageSignal},
	} {
		t.Run(name, func(t *testing.T) {
			snap := runOnePass(t, "confirm-cell", &core.Intent{Approach: "union", MaxTurns: 5,
				Objective: IntentObjective(IntentKindExploit, "test q"), Question: "Is q vulnerable to SQL injection?"},
				proofSink{tc.verified}, func(_ context.Context, w *WorkContext) (Action, error) {
					if w.Turn == 0 {
						return Action{Kind: ActionWrite, Write: &Write{Kind: WriteFinding,
							Finding: &FindingReport{Title: tc.title, URL: "https://a.test/search"}}}, nil
					}
					return Action{Kind: ActionFinish, Summary: "done"}, nil
				})
			if got := snap.Coverage[0].State; got != tc.want {
				t.Fatalf("cell = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestUnfinishedPassSaysWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		act  Action
		want knowledge.FailureClass
	}{
		"budget":        {Action{Kind: ActionFinish, Summary: "s", Incomplete: "budget"}, knowledge.FailureBudget},
		"step cap":      {Action{Kind: ActionFinish, Summary: "s", Incomplete: "step_cap"}, knowledge.FailureStepCap},
		"invalid calls": {Action{Kind: ActionFinish, Summary: "s", Incomplete: "refused"}, knowledge.FailureInvalidCalls},
		"dead end":      {Action{Kind: ActionPause, Summary: "s"}, knowledge.FailureDeadEnd},
		"model died":    {providerAct(), knowledge.FailureProvider},
		"docker down":   {envAct(), knowledge.FailureEnvironment},
		"no reason":     {Action{Kind: ActionFinish, Summary: "s", Incomplete: "setup"}, knowledge.FailureUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			snap := runOnePass(t, "why", &core.Intent{Objective: IntentObjective(IntentKindExploit, "x"), Approach: "a", MaxTurns: 3},
				nil, func(context.Context, *WorkContext) (Action, error) { return tc.act, nil })
			if got := snap.Attempts[0].Failure; got != tc.want {
				t.Fatalf("failure = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLaterVerdictWithdrawsProof(t *testing.T) {
	s := &passRun{}
	a, b := core.ProvenFinding{ID: "a"}, core.ProvenFinding{ID: "b"}
	s.noteVerdict(a, true)
	s.noteVerdict(b, true)
	s.noteVerdict(a, false)
	if len(s.proven) != 1 || s.proven[0] != b {
		t.Fatalf("proven = %v, want only b", s.proven)
	}
}

func TestProvenCellIsNotADivergence(t *testing.T) {
	cell := knowledge.CoverageCell{ID: "c", Question: "q", State: knowledge.CoverageConfirmed, EvidenceIDs: []string{"e"}}
	if renderCoverageDivergence(&knowledge.Snapshot{Coverage: []knowledge.CoverageCell{cell}}) == "" {
		t.Fatal("a confirmation without proof must be flagged")
	}
	cell.ConfirmedBy = "f"
	if got := renderCoverageDivergence(&knowledge.Snapshot{Coverage: []knowledge.CoverageCell{cell}}); got != "" {
		t.Fatalf("a proven cell was flagged: %s", got)
	}
}

// TestPassShowedSignal: a pass that proved a finding is signal even with no
// new report (the late-bind case), but an empty pass is not.
func TestPassShowedSignal(t *testing.T) {
	cases := map[string]struct {
		in   core.Intent
		want bool
	}{
		"reported":          {core.Intent{Found: 1}, true},
		"proved only":       {core.Intent{Proven: []core.ProvenFinding{{ID: "f1"}}}, true},
		"reported + proved": {core.Intent{Found: 2, Proven: []core.ProvenFinding{{ID: "f1"}}}, true},
		"empty":             {core.Intent{}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := passShowedSignal(&tc.in); got != tc.want {
				t.Fatalf("passShowedSignal = %v, want %v", got, tc.want)
			}
		})
	}
}
