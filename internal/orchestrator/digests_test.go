package orchestrator

// Tiered memory tests (Phase 3.5): the hot window stays full,
// older terminal intents roll into per-goal digests, and the digest size
// is bounded no matter how long the campaign ran.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func coldIntent(state core.IntentState, goal, objective, approach, summary string) core.Intent {
	return core.Intent{State: state, GoalID: goal, Objective: IntentObjective(IntentKindExploit, objective),
		Approach: approach, ResultSummary: summary}
}

func TestColdDigestsRollup(t *testing.T) {
	title := func(id string) string {
		if id == "g1" {
			return "prove SQL injection"
		}
		return ""
	}
	var rec []core.Intent
	// 8 hot-window intents (newest first) - they stay HOT.
	for i := 0; i < 8; i++ {
		rec = append(rec, coldIntent(core.IntentDone, "g1", "probe login", "GET probes", "ok"))
	}
	// 12 older intents, mixed outcomes, beyond the window.
	for i := 0; i < 8; i++ {
		rec = append(rec, coldIntent(core.IntentDone, "g1", "probe login", "GET probes v2", "no sqli"))
	}
	rec = append(rec, coldIntent(core.IntentFailed, "g1", "dump database", "UNION dump", "error: no union"))
	rec = append(rec, coldIntent(core.IntentFailed, "g1", "dump database", "error-based dump", "error: filtered"))
	rec = append(rec, coldIntent(core.IntentDone, "g2", "map api", "crawl", "mapped"))
	rec = append(rec, coldIntent(core.IntentDone, "g2", "map api", "crawl v2", "mapped more"))

	dg := coldDigests(rec, title)
	if len(dg) == 0 {
		t.Fatal("cold digest empty with 24 terminal intents")
	}
	var g1, g2 *ColdDigest
	for i := range dg {
		switch dg[i].Label {
		case "prove SQL injection":
			g1 = &dg[i]
		case "exploit intents": // g2 has no goal title: the kind labels it
			g2 = &dg[i]
		}
	}
	if g1 == nil || g1.Done != 8 || g1.Failed != 2 {
		t.Fatalf("g1 digest wrong: %+v", g1)
	}
	if len(g1.Last) != coldMaxLines {
		t.Fatalf("g1 lines = %d, want %d", len(g1.Last), coldMaxLines)
	}
	if len(g1.DeadEnds) != 2 || !strings.Contains(g1.DeadEnds[0], "UNION dump") {
		t.Fatalf("g1 dead approaches = %v", g1.DeadEnds)
	}
	if g2 == nil || g2.Done != 2 || g2.Failed != 0 {
		t.Fatalf("g2 digest wrong: %+v", g2)
	}
	// Size bound: every digest line is bounded.
	for _, d := range dg {
		if l := len(renderColdDigest(d)); l > 800 {
			t.Fatalf("digest line too long (%d): %s", l, renderColdDigest(d))
		}
	}
}

// TestColdDigestBoundedUnderFlood pins the "N+50 intents render the same
// size" contract: flooding the cold tier cannot grow the digest beyond
// its caps.
func TestColdDigestBoundedUnderFlood(t *testing.T) {
	title := func(string) string { return "one goal" }
	build := func(n int) []core.Intent {
		rec := make([]core.Intent, 0, n)
		for i := 0; i < n; i++ {
			rec = append(rec, coldIntent(core.IntentDone, "g", "probe", "approach", "s"))
		}
		return rec
	}
	small := coldDigests(build(10), title)
	big := coldDigests(build(48), title)
	if len(small) != len(big) || len(big) != 1 {
		t.Fatalf("digest groups = %d (10) vs %d (48), want both 1", len(small), len(big))
	}
	if len(small[0].Last) != coldMaxLines || len(big[0].Last) != coldMaxLines {
		t.Fatalf("digest lines unbounded: %d vs %d", len(small[0].Last), len(big[0].Last))
	}
	// The flooded digest reports its overflow honestly, not silently. The
	// cold tier is CAPPED at coldDepth (32) beyond the hot window: 32 - 2
	// rendered lines = 30 older lines counted.
	if big[0].More != 30 {
		t.Fatalf("overflow count = %d, want 30", big[0].More)
	}
	if l := len(renderColdDigest(big[0])); l > 800 {
		t.Fatalf("flooded digest line too long: %d", l)
	}
}

// TestCaseFileRendersColdMemory pins the section and the hot/cold split.
func TestCaseFileRendersColdMemory(t *testing.T) {
	var rec []core.Intent
	for i := 0; i < journalDepth+3; i++ {
		rec = append(rec, coldIntent(core.IntentDone, "g1", "probe login", "GET probes", "done line"))
	}
	view := &PlanView{
		TokensLeft: 100_000,
		Recent:     rec,
		Cold:       coldDigests(rec, func(string) string { return "prove SQL injection" }),
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "COLD MEMORY") || !strings.Contains(cf, "3 done, 0 failed") {
		t.Fatalf("cold memory section missing or wrong:\n%s", cf)
	}
	// The hot journal renders the newest 8; the digest is one line.
	if strings.Count(cf, "COLD MEMORY") != 1 {
		t.Errorf("cold section rendered twice:\n%s", cf)
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "COLD MEMORY") {
		t.Errorf("cold section rendered with an empty history:\n%s", plain)
	}
}
