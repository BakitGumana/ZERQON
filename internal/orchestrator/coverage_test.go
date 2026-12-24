package orchestrator

// The coverage ledger's contract: intents register cells idempotently,
// completion closes them with the recorded outcome (success OR failure -
// the outcome is the fact), a waive is a named operator decision on an
// OPEN cell only, and every entry point is nil-safe because tests and
// CLI runs build engines without a ledger.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func intent(kind, objective string) *core.Intent {
	// The kind lives in the objective text (the planner's own grammar,
	// "[kind] objective"); kindOf parses it back out.
	return &core.Intent{TaskID: "t", Objective: "[" + kind + "] " + objective}
}

func TestCoverageRegisterCloseWaive(t *testing.T) {
	c := NewCoverage()
	c.RegisterForIntent(intent("recon", "map the target"))
	c.RegisterForIntent(intent("recon", "map the target")) // idempotent
	if got := len(c.Cells()); got != 1 {
		t.Fatalf("cells = %d, want 1 (re-registration must not grow the ledger)", got)
	}

	// A failed pass closes its cell with the failure AS the outcome.
	c.CloseForIntent(intent("recon", "map the target"), "module ladder failed: dead target")
	cells := c.Cells()
	if cells[0].State != CellClosed || !strings.Contains(cells[0].Outcome, "dead target") || cells[0].By != "worker" {
		t.Fatalf("cell after completion = %+v", cells[0])
	}

	// A waive on a closed cell refuses: the decision surface is for STUCK
	// work, not for rewriting history.
	if err := c.Waive(cells[0].Key, "operator"); err == nil {
		t.Fatal("waiving a closed cell must refuse")
	}

	// An open cell waives with the operator's name on it.
	c.RegisterForIntent(intent("exploit", "prove sqli"))
	if err := c.Waive(cellKey(intent("exploit", "prove sqli")), "dana"); err != nil {
		t.Fatalf("waive: %v", err)
	}
	cells = c.Cells()
	last := cells[len(cells)-1]
	if last.State != CellWaived || last.By != "dana" {
		t.Fatalf("waived cell = %+v", last)
	}
	if c.Open() != 0 {
		t.Fatalf("open = %d, want 0", c.Open())
	}
}

func TestCoverageUnknownKeyAndNilSafety(t *testing.T) {
	c := NewCoverage()
	if err := c.Waive("nope:missing", "operator"); err == nil || !strings.Contains(err.Error(), "unknown cell") {
		t.Fatalf("unknown cell must refuse: %v", err)
	}

	// Nil ledger: every entry point is a no-op, because CLI runs and old
	// tests build engines without one.
	var nilLed *Coverage
	nilLed.RegisterForIntent(intent("recon", "x"))
	nilLed.CloseForIntent(intent("recon", "x"), "done")
	if err := nilLed.Waive("x", "op"); err == nil {
		t.Fatal("nil ledger waive must refuse, not panic")
	}
	if nilLed.Cells() != nil || nilLed.Open() != 0 {
		t.Fatal("nil ledger reads as empty")
	}
	if (&Engine{}).Coverage() != nil {
		t.Fatal("engine without a ledger must return nil")
	}
}
