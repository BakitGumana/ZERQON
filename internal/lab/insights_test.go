package lab

// Phase 5 tests: the derived insights (planner prompt economics from
// traces, attempt-level retry recovery from the canonical ledger) and the
// expanded dev corpus. Read-model only - nothing here decides anything.

import (
	"encoding/json"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

func TestPlannerPromptStats(t *testing.T) {
	mk := func(role string, est int) core.Trace {
		raw, _ := json.Marshal(map[string]any{"prompt_est_tokens": est})
		return core.Trace{Role: role, Kind: "plan", Payload: raw}
	}
	traces := []core.Trace{
		mk("planner", 1000),
		mk("planner", 3000),
		mk("planner", 2000),
		mk("worker-1", 9000),            // workers never count
		{Role: "planner", Kind: "plan"}, // no payload: skipped
	}
	s := plannerPromptStats(traces)
	if s.Decisions != 3 || s.Max != 3000 {
		t.Fatalf("stats wrong: %+v", s)
	}
	if s.Mean < 1999 || s.Mean > 2001 {
		t.Fatalf("mean wrong: %f", s.Mean)
	}
	if plannerPromptStats(nil).Decisions != 0 {
		t.Fatal("no traces: no stats")
	}
	// A trace without the telemetry field counts as nothing.
	raw, _ := json.Marshal(map[string]any{"action": "noop"})
	if got := plannerPromptStats([]core.Trace{{Role: "planner", Payload: raw}}).Decisions; got != 0 {
		t.Fatalf("telemetry-less trace counted: %d", got)
	}
}

func TestDeriveAttemptRecovery(t *testing.T) {
	at := func(seq int, sig string, valid bool, failure knowledge.FailureClass) knowledge.Attempt {
		return knowledge.Attempt{
			ID: "att_" + string(rune('a'+seq)), Seq: int64(seq),
			Surface: sig, Question: "q", Technique: "t", PayloadFamily: "p", AuthContext: "a",
			Valid: valid, Failure: failure, State: knowledge.AttemptCompleted,
		}
	}
	// Signature A: invalid then valid -> retried + recovered.
	// Signature B: invalid then invalid -> retried, not recovered.
	// Signature C: valid only -> untouched.
	snap := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		at(1, "A", false, knowledge.FailureEnvironment),
		at(2, "B", false, knowledge.FailureTarget),
		at(3, "A", true, ""),
		at(4, "B", false, knowledge.FailureTool),
		at(5, "C", true, ""),
	}}
	got := deriveAttemptRecovery(snap)
	if got.Retried != 2 || got.Recovered != 1 {
		t.Fatalf("recovery wrong: %+v", got)
	}
	if got.Rate() < 0.49 || got.Rate() > 0.51 {
		t.Fatalf("rate wrong: %f", got.Rate())
	}
	// A valid attempt BEFORE the invalid one does not recover (order
	// matters: the recovery follows the failure).
	snap2 := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		at(1, "D", true, ""),
		at(2, "D", false, knowledge.FailureEnvironment),
	}}
	if got := deriveAttemptRecovery(snap2); got.Retried != 0 || got.Recovered != 0 {
		t.Fatalf("pre-failure validity must not count: %+v", got)
	}
	// Interrupted attempts are invalid priors - a later valid attempt
	// recovers the restart.
	snap3 := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		{ID: "a", Seq: 1, Surface: "E", Question: "q", Technique: "t", PayloadFamily: "p", AuthContext: "a",
			State: knowledge.AttemptInterrupted, Valid: false},
		{ID: "b", Seq: 2, Surface: "E", Question: "q", Technique: "t", PayloadFamily: "p", AuthContext: "a",
			State: knowledge.AttemptCompleted, Valid: true},
	}}
	if got := deriveAttemptRecovery(snap3); got.Retried != 1 || got.Recovered != 1 {
		t.Fatalf("restart recovery: %+v", got)
	}
	if deriveAttemptRecovery(nil).Retried != 0 {
		t.Fatal("nil snapshot: nothing")
	}
}

func TestDevCorpusExpanded(t *testing.T) {
	cases, err := LoadCorpus("../../lab/cases/dev")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 8 {
		t.Fatalf("dev corpus too small: %d", len(cases))
	}
	seen := map[Category]int{}
	ids := map[string]bool{}
	for _, c := range cases {
		seen[c.Category]++
		if ids[c.ID] {
			t.Errorf("duplicate case id %q", c.ID)
		}
		ids[c.ID] = true
	}
	for _, cat := range []Category{CategoryDetection, CategoryReasoning, CategoryReliability} {
		if seen[cat] < 2 {
			t.Errorf("dev corpus needs >=2 %s cases, has %d", cat, seen[cat])
		}
	}
}
