package orchestrator

// Debrief journal rendering tests (Phase 4.5): a pass summary with a
// labeled debrief section renders base + debrief sub-line; old free-text
// summaries render whole.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestSplitDebrief(t *testing.T) {
	summary := "findings=0 steps=2 pass done\ndebrief: falsified: sqli on /login | pivots: /api/v2"
	base, debrief := splitDebrief(summary)
	if !strings.HasPrefix(base, "findings=0") || strings.Contains(base, "debrief:") {
		t.Fatalf("base = %q", base)
	}
	if !strings.Contains(debrief, "falsified:") || !strings.Contains(debrief, "pivots:") {
		t.Fatalf("debrief = %q", debrief)
	}
	// Old free-text summaries have no section and render whole.
	base2, debrief2 := splitDebrief("just a plain summary")
	if base2 != "just a plain summary" || debrief2 != "" {
		t.Fatalf("plain summary split wrong: %q / %q", base2, debrief2)
	}
}

func TestJournalRendersDebriefSubLine(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Recent: []core.Intent{
			{ID: "i1", Objective: IntentObjective(IntentKindExploit, "prove sqli"),
				State: core.IntentDone, ResultSummary: "pass done\ndebrief: falsified: sqli on /login | pivots: /api/v2"},
			{ID: "i2", Objective: IntentObjective(IntentKindRecon, "map"),
				State: core.IntentDone, ResultSummary: "plain old summary"},
		},
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "debrief: falsified: sqli on /login") {
		t.Fatalf("journal lost the debrief sub-line:\n%s", cf)
	}
	if !strings.Contains(cf, "plain old summary") {
		t.Fatalf("old free-text summary vanished:\n%s", cf)
	}
	// The base line does not carry the debrief inline (it has its own line).
	lines := strings.Split(cf, "\n")
	for _, l := range lines {
		if strings.HasPrefix(l, "  [exploit]") && strings.Count(l, "debrief:") > 0 {
			t.Errorf("debrief inline in the base line: %q", l)
		}
	}
}
