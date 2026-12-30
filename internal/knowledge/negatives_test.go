package knowledge

// P2 honest-negatives tests: only cells that closed through a VALID
// no-signal attempt are proof of absence - waivers, blocked and
// inconclusive states are skips or unknowns, never clean bills.

import (
	"strings"
	"testing"
)

func negativesSnapshot() *Snapshot {
	return &Snapshot{Coverage: []CoverageCell{
		{ID: "cov_clean1", SubjectName: "app.example.test", Question: "is /admin gated",
			Method: "auth_matrix", AuthContext: "anonymous", State: CoverageNoSignal,
			ValidAttempts: 2, LastReason: "auth_matrix swap returned 403 for both principals"},
		{ID: "cov_clean2", SubjectName: "app.example.test", Question: "does /backup.zip exist",
			Method: "dir_fuzz", State: CoverageNoSignal, ValidAttempts: 1},
		// NOT clean bills:
		{ID: "cov_waived", Question: "legacy api", State: CoverageOutOfScope},
		{ID: "cov_blocked", Question: "waf'd endpoint", State: CoverageBlocked},
		{ID: "cov_inconclusive", Question: "flaky target", State: CoverageInconclusive},
		{ID: "cov_signal", Question: "id found", State: CoverageSignal},
	}}
}

func TestTestedCleanRecordsOnlyNoSignalCells(t *testing.T) {
	records := TestedCleanRecords(negativesSnapshot())
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2 (only tested_no_signal cells): %+v", len(records), records)
	}
	if records[0].Question != "is /admin gated" || records[0].Attempts != 2 {
		t.Fatalf("record fields: %+v", records[0])
	}
}

func TestRenderTestedCleanShapesTheSection(t *testing.T) {
	out := RenderTestedClean(TestedCleanRecords(negativesSnapshot()))
	for _, want := range []string{
		"## Tested and clean",
		"evidence of absence",
		"is /admin gated",
		"2 valid attempt(s), no signal",
		"auth_matrix",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q:\n%s", want, out)
		}
	}
	// Waived/blocked/inconclusive cells must NOT read as clean.
	for _, banned := range []string{"legacy api", "waf'd endpoint", "flaky target", "id found"} {
		if strings.Contains(out, banned) {
			t.Fatalf("a non-clean cell leaked into the section: %q", banned)
		}
	}
}

func TestRenderTestedCleanEmpty(t *testing.T) {
	if out := RenderTestedClean(nil); out != "" {
		t.Fatalf("no records must render no section: %q", out)
	}
	if out := RenderTestedClean(TestedCleanRecords(&Snapshot{})); out != "" {
		t.Fatalf("empty snapshot must render no section: %q", out)
	}
}
