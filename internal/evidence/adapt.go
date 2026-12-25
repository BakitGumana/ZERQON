package evidence

// The bridge to the classic findings shape: v2 campaigns record their
// findings HERE (verified, proof-bound), while the report/bounty/narrative
// renderers read the classic findings table. These adapters let a report
// cover BOTH sources without moving rows between stores - the evidence
// store stays the v2 system of record, and the report is a merged VIEW.

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// StorageFinding converts one evidence finding into the classic findings
// row shape the renderers consume. The mapping is field-for-field with one
// vocabulary alignment: v2's "verified" (program-granted proof) reads as
// the classic table's "vulnerable" - the strongest claim either store can
// make, so the merged report speaks one verdict language. Suspected,
// filtered and inconclusive travel unchanged, and nothing is ever
// upgraded beyond what the proof supports.
func (f *Finding) StorageFinding(evs []core.Evidence) storage.Finding {
	verdict := core.Verdict(f.Verdict)
	if Verdict(f.Verdict) == VerdictVerified {
		verdict = core.VerdictVulnerable
	}
	return storage.Finding{
		Finding: core.Finding{
			ID:          f.ID,
			ScanID:      f.TaskID,
			Title:       f.Title,
			Severity:    core.Severity(f.Severity),
			Verdict:     verdict,
			Confidence:  f.Confidence,
			Asset:       f.URL,
			Module:      f.Module,
			Description: f.Description,
			Remediation: f.Remediation,
			Fingerprint: f.Fingerprint,
			CreatedAt:   f.CreatedAt,
		},
		EvidenceRows: evs,
	}
}

// mergeKey is the duplicate key for the merged report view: a chat draft
// restating an engine finding (same title on the same asset) collapses
// into the engine row.
func mergeKey(title, asset string) string {
	return strings.ToLower(strings.TrimSpace(title)) + "|" + strings.ToLower(strings.TrimSpace(asset))
}

// MergeIntoFindings merges the task's v2 evidence findings (with their
// bound proof) into the classic findings list. Duplicates - by fingerprint
// or by title+asset, e.g. a chat draft restating an engine finding -
// collapse: the ENGINE's proof-bound row replaces the table row, so a
// merged report never shows the same finding twice with the weaker
// verdict. Unrelated table rows are untouched.
func MergeIntoFindings(ctx context.Context, existing []storage.Finding, ev Store, taskID string, limit int) ([]storage.Finding, error) {
	if ev == nil || taskID == "" {
		return existing, nil
	}
	v2findings, err := ev.ListFindings(ctx, taskID, limit)
	if err != nil {
		return existing, err
	}
	if len(v2findings) == 0 {
		return existing, nil
	}
	out := existing
	replaceIdx := func(fp, key string) int {
		for i := range out {
			if fp != "" && out[i].Fingerprint == fp {
				return i
			}
			if mergeKey(out[i].Title, out[i].Asset) == key {
				return i
			}
		}
		return -1
	}
	for i := range v2findings {
		vf := &v2findings[i]
		rows, err := ev.ListEvidence(ctx, vf.ID)
		if err != nil {
			rows = nil // the finding without its proof still reports; proof absence is visible
		}
		evs := make([]core.Evidence, 0, len(rows))
		for _, e := range rows {
			evs = append(evs, core.Evidence{Kind: string(e.POE), Content: e.Quote, Metadata: map[string]string{
				"verify_status": string(e.VerifyStatus), "traffic_id": e.TrafficID, "note": e.Note,
			}})
		}
		converted := vf.StorageFinding(evs)
		if idx := replaceIdx(vf.Fingerprint, mergeKey(vf.Title, vf.URL)); idx >= 0 {
			out[idx] = converted
			continue
		}
		out = append(out, converted)
	}
	return out, nil
}
