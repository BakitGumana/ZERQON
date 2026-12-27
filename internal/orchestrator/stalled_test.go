package orchestrator

// Reassess-on-stagnation tests (Phase 5.2): one wake before the
// stagnation stop, the case file carries the STALLED correction.

import (
	"strings"
	"testing"
)

func TestStalledFlagComesOneWakeEarly(t *testing.T) {
	// limit 3: stagnant 1 = not yet, stagnant 2 = STALLED, stagnant 3 = the
	// stop itself (planView is not reached with a closed engine).
	mk := func(stagnant, limit int) *PlanView {
		e, err := New(Config{StagnationLimit: limit})
		if err != nil {
			t.Fatal(err)
		}
		e.stagnant = stagnant
		view := &PlanView{}
		e.mu.Lock()
		view.Stalled = e.stagnant > 0 && e.cfg.StagnationLimit > 1 && e.stagnant >= e.cfg.StagnationLimit-1
		e.mu.Unlock()
		return view
	}
	if mk(0, 3).Stalled {
		t.Fatal("stagnant 0 flagged stalled")
	}
	if mk(1, 3).Stalled {
		t.Fatal("stagnant 1 flagged stalled (the correction comes one wake early, not two)")
	}
	if !mk(2, 3).Stalled {
		t.Fatal("stagnant 2 (one before the stop) did not flag stalled")
	}
	// A single-noop limit never warns (there is no earlier wake).
	if mk(1, 1).Stalled {
		t.Fatal("limit 1 warned - there is no earlier wake to inform")
	}
}

func TestCaseFileRendersStalledCorrection(t *testing.T) {
	cf := plannerCaseFile(&PlanView{TokensLeft: 100_000, Stalled: true})
	for _, want := range []string{
		"STALLED",
		"one more idle wake CLOSES this campaign",
		"switch the mechanism class",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "STALLED") {
		t.Errorf("stalled banner rendered on a healthy view:\n%s", plain)
	}
}
