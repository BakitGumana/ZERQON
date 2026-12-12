package evidence

// The product surface of the retest loop (inventory 50/51): re-run the
// finding's own captured request and judge the quote against the NEW
// response. Retest semantics stay honest - cannot_confirm means "the
// exchange did not reproduce", never "the bug is fixed".

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// ReplayCheck returns a retest check that re-sends the finding's first bound
// exchange (verbatim request) and reports whether the bound quote still
// survives verbatim in the NEW response.
//
// It returns nil when the finding has no replayable evidence row - the
// caller then reports cannot_confirm rather than fabricating a check.
func (v *Verifier) ReplayCheck(findingID string) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		rows, err := v.store.ListEvidence(ctx, findingID)
		if err != nil {
			return false, err
		}
		var row *Evidence
		for i := range rows {
			if rows[i].TrafficID != "" && strings.TrimSpace(rows[i].Quote) != "" {
				row = &rows[i]
				break
			}
		}
		if row == nil {
			return false, fmt.Errorf("evidence: finding %s has no bound exchange+quote to replay", findingID)
		}
		_, rawReq, _, err := v.traffic.Get(ctx, row.TrafficID)
		if err != nil {
			return false, fmt.Errorf("evidence: bound exchange %s: %w", row.TrafficID, err)
		}
		respRaw, _, _, err := traffic.Replay(ctx, rawReq)
		if err != nil {
			// A failed replay is a retest observation, not a tool error.
			return false, nil
		}
		body, _, err := traffic.ResponseBody(respRaw)
		if err != nil {
			return false, nil
		}
		return strings.Contains(string(body), row.Quote), nil
	}
}
