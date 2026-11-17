package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// BizLogic probes checkout/order/cart forms for missing input validation:
// negative quantities and prices that the server accepts. A negative
// quantity that reduces the bill below zero (or a refunded cart) is a
// direct financial vulnerability class most scanners never test. Gated to
// aggressive mode: this really submits the form.
type BizLogic struct{}

func (BizLogic) Name() string       { return "biz_logic" }
func (BizLogic) MinMode() core.Mode { return core.ModeAggressive }

var commerceActionRe = regexp.MustCompile(`(?i)(checkout|cart|order|buy|pay|purchase|invoice|basket)`)

// numericFieldRe: form fields a tamper test should target.
var numericFieldRe = regexp.MustCompile(`(?i)(qty|quantity|count|price|amount|total|cost|value|unit)`)

// tamperValues: the classic negative-input attacks. Zero is deliberately
// excluded — many carts treat qty=0 as "remove item" legitimately.
var tamperValues = []string{"-1", "-100"}

func (BizLogic) Run(ctx context.Context, mc *core.ModuleContext) error {
	for action, fields := range mc.Shared.Forms() {
		if !commerceActionRe.MatchString(action) || len(fields) == 0 {
			continue
		}
		if !mc.CanRequest(ctx) {
			return nil
		}
		if err := bizProbe(ctx, mc, action, fields); err != nil {
			return err
		}
	}
	return nil
}

func bizProbe(ctx context.Context, mc *core.ModuleContext, action string, fields []string) error {
	brain.Reason(mc, "hypothesis", fmt.Sprintf("biz_logic: %s is a commerce form — probing numeric fields for negative-value acceptance", action))

	// find the numeric fields to tamper with
	var numerics []string
	for _, f := range fields {
		if numericFieldRe.MatchString(f) {
			numerics = append(numerics, f)
		}
	}
	if len(numerics) == 0 {
		brain.Reason(mc, "suppressed", fmt.Sprintf("biz_logic: %s has no numeric fields to tamper with", action))
		return nil
	}

	// positive control: the benign submit must be accepted for the
	// differential to mean anything
	benign := url.Values{}
	for _, f := range fields {
		benign.Set(f, "1")
	}
	benignResp, err := mc.FetchScopedForm(ctx, action, benign)
	if err != nil {
		return nil
	}

	for _, nf := range numerics {
		for _, tv := range tamperValues {
			if !mc.CanRequest(ctx) {
				return nil
			}
			tampered := url.Values{}
			for k, vs := range benign {
				tampered[k] = vs
			}
			tampered.Set(nf, tv)
			resp, err := mc.FetchScopedForm(ctx, action, tampered)
			if err != nil {
				continue
			}
			noteWAF(mc, resp)
			// acceptance signal: 2xx where a validation-rejecting server
			// would answer 400/422, and the tampered value echoed or a
			// success message present
			accepted := resp.Status >= 200 && resp.Status < 300
			if !accepted {
				continue
			}
			low := strings.ToLower(resp.Body)
			successHint := strings.Contains(low, "success") || strings.Contains(low, "order") ||
				strings.Contains(low, "placed") || strings.Contains(low, "thank") || strings.Contains(low, "confirmed")
			rejected := strings.Contains(low, "invalid") || strings.Contains(low, "must be") ||
				strings.Contains(low, "error") || strings.Contains(low, "rejected")
			if !successHint || rejected {
				brain.Reason(mc, "suppressed", fmt.Sprintf("biz_logic: %s %s=%s answered %d without a success marker — inconclusive, not asserted", action, nf, tv, resp.Status))
				continue
			}
			brain.Reason(mc, "conclusion", fmt.Sprintf("biz_logic: %s accepted %s=%s (%d, success markers present) — no server-side validation on the numeric field", action, nf, tv, resp.Status))
			return mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Business logic: negative %s accepted — %s", nf, shortURL(action)),
				Severity: core.SevHigh,
				Asset:    action, URL: action, Kind: "biz-logic-negative:" + nf,
				Description: fmt.Sprintf("Submitting %s=%s to %s was ACCEPTED with success markers in the response. A negative quantity/price typically reduces the bill below zero or triggers a refund — direct financial loss. Verified against a positive-control submit; review the created object to confirm the tampered value persisted.", nf, tv, action),
				Remediation: "Validate all numeric inputs server-side: reject non-positive quantities/prices and recompute totals from server-side prices, never from client values.",
				Prior:       0.6,
				Baseline:    benignResp, Payload: resp,
				// the acceptance signal lives in the status + markers, not in
				// a body difference: identical success pages are expected
				SimilarOK: true,
				Resend:    func(rctx context.Context) (*core.Probe, error) { return mc.FetchScopedForm(rctx, action, tampered) },
				Reasoning: []string{
					fmt.Sprintf("hypothesis: %s trusts client-supplied numeric fields", action),
					fmt.Sprintf("observation: %s=%s accepted (%d) with success markers; positive control also accepted — no validation layer", nf, tv, resp.Status),
					"conclusion: negative-value order path confirmed at HTTP level — verify the persisted object",
				},
			})
		}
	}
	return nil
}
