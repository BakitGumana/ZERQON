package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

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
