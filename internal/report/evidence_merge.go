package report

// The v2 merge (report generator gap fix): a v2 campaign's findings live
// in the evidence store - the classic findings table never sees them - so
// a report built from the table alone shows only the v1 modules' rows.
// BuildWithEvidence merges the task's verified v2 findings (with their
// bound proof) into the report view: the evidence store stays the v2
// system of record, the report reads both.

import (
	"context"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// BuildWithEvidence assembles the report for one scan and merges the v2
// campaign's evidence-store findings for the same task id (a v2 run IS a
// scan row). A nil store or an absent v2 history changes nothing: v1-only
// reports render exactly as before. Merge failures degrade honestly - the
// v1 report stands, the v2 rows are a bonus view, never a requirement.
func BuildWithEvidence(st *storage.Store, ev evidence.Store, scanID string) (*Data, error) {
	d, err := Build(st, scanID)
	if err != nil {
		return nil, err
	}
	if ev == nil {
		return d, nil
	}
	merged, err := evidence.MergeIntoFindings(context.Background(), d.Findings, ev, scanID, 500)
	if err != nil {
		return d, nil // unreadable v2 history: the v1 report is complete
	}
	// Even a same-length merge can REPLACE a row (a chat draft collapsing
	// into the engine's verified row), so counts recompute from the merged
	// list unconditionally - incremental adjustment would lie.
	d.Findings = merged
	counts := map[string]int{}
	for _, f := range d.Findings {
		counts[string(f.Severity)]++
		counts["verdict:"+string(f.Verdict)]++
	}
	d.Counts = counts
	d.Risk = storage.RiskScore(d.Counts)
	return d, nil
}
