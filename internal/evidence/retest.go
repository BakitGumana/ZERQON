package evidence

// The product surface of the retest loop (inventory 50/51): re-run the
// finding's own captured request and judge the quote against the NEW
// response. Retest semantics stay honest - cannot_confirm means "the
// exchange did not reproduce", never "the bug is fixed".

import (
	"context"
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/traffic"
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
		// An error here means the test did not run. It must reach the
		// lifecycle as cannot_confirm: "no answer" is not "fixed".
		replayQuote := func(ev *Evidence) (fires bool, status, captured int, err error) {
			rec, rawReq, _, err := v.traffic.Get(ctx, ev.TrafficID)
			if err != nil {
				return false, 0, 0, fmt.Errorf("evidence: exchange %s: %w", ev.TrafficID, err)
			}
			respRaw, status, _, err := traffic.ReplayWith(ctx, rawReq, traffic.ReplayOptions{URL: rec.URL})
			if err != nil {
				return false, 0, 0, fmt.Errorf("evidence: replay did not run: %w", err)
			}
			body, _, err := traffic.ResponseBody(respRaw)
			if err != nil {
				return false, 0, 0, fmt.Errorf("evidence: replayed response: %w", err)
			}
			return strings.Contains(string(body), ev.Quote), status, rec.Status, nil
		}
		reproduces, _, _, err := replayQuote(row)
		if err != nil {
			return false, err
		}
		if !reproduces {
			if control == nil {
				return false, nil
			}
			// A WAF or an outage also silences the payload: the benign
			// control has to answer the way it did at capture time.
			_, status, captured, cerr := replayQuote(control)
			if cerr != nil {
				return false, cerr
			}
			if captured != 0 && status != captured {
				return false, fmt.Errorf("evidence: control answers %d, captured %d: blocked or broken, cannot confirm a fix", status, captured)
			}
			return false, nil
		}
		if control != nil {
			if echo, _, _, cerr := replayQuote(control); cerr == nil && echo {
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
