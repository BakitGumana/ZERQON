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

// ReplayCheck returns a retest check that re-sends the finding's first
// bound exchange (verbatim request) and reports whether the bound quote
// still survives verbatim in the NEW response.
//
// Control-aware (Phase 1.3): when the finding carries a negative-control
// row, its exchange is replayed too and the check passes only when the
// fresh attack response carries the quote AND the fresh control response
// does not - a static page or cached error that echoes everything must not
// read as "still reproducible" either.
//
// It returns an error when the finding has no replayable evidence row - the
// caller then reports cannot_confirm rather than fabricating a check.
func (v *Verifier) ReplayCheck(findingID string) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		rows, err := v.store.ListEvidence(ctx, findingID)
		if err != nil {
			return false, err
		}
		var row, control *Evidence
		for i := range rows {
			if rows[i].TrafficID == "" || strings.TrimSpace(rows[i].Quote) == "" {
				continue
			}
			if rows[i].Control {
				if control == nil {
					control = &rows[i]
				}
				continue
			}
			if row == nil {
				row = &rows[i]
			}
		}
		if row == nil {
			return false, fmt.Errorf("evidence: finding %s has no bound exchange+quote to replay", findingID)
		}
		replayQuote := func(ev *Evidence) (bool, bool) {
			_, rawReq, _, err := v.traffic.Get(ctx, ev.TrafficID)
			if err != nil {
				return false, false
			}
			respRaw, _, _, err := traffic.Replay(ctx, rawReq)
			if err != nil {
				// A failed replay is a retest observation, not a tool error.
				return false, false
			}
			body, _, err := traffic.ResponseBody(respRaw)
			if err != nil {
				return false, false
			}
			return strings.Contains(string(body), ev.Quote), true
		}
		reproduces, _ := replayQuote(row)
		if !reproduces {
			return false, nil
		}
		if control != nil {
			if echo, ok := replayQuote(control); ok && echo {
				// The benign request still echoes the marker: the quote is
				// not a reliable signal. An error (not false,nil) so the
				// retest lifecycle reports cannot_confirm - NEVER "fixed",
				// which would auto-close a finding the target never stopped
				// serving.
				return false, fmt.Errorf("control response also contains the quote (static reflection): cannot confirm")
			}
		}
		return true, nil
	}
}
