package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// MassAssign tests whether state-changing endpoints accept privilege
// fields the form never sends: appending "role=admin"/"is_admin=true" to
// a legitimate submit and watching whether the privilege sticks. Requires
// an authenticated session — without one there is nothing to elevate.
// Reported as suspected: privilege stickiness needs manual confirmation.
type MassAssign struct{}

func (MassAssign) Name() string       { return "mass_assign" }
func (MassAssign) MinMode() core.Mode { return core.ModeAggressive }

var massActionRe = regexp.MustCompile(`(?i)(user|account|profile|settings|register|signup|admin|member|employee|order|checkout|profile)`)

var privilegeFields = []string{
	"role=admin",
	"is_admin=true",
	"admin=true",
	"user_type=admin",
	"level=9",
}

func (MassAssign) Run(ctx context.Context, mc *core.ModuleContext) error {
	// requires a working session: without it the test proves nothing
	if !mc.Settings.AuthEnabled || mc.Shared == nil || mc.Shared.Brain() == nil || !mc.Shared.Brain().Auth.LoggedIn {
		brain.Reason(mc, "suppressed", "mass_assign: needs an authenticated session (configure credentials in Settings) — skipping honestly")
		return nil
	}
	forms := mc.Shared.Forms()
	if len(forms) == 0 {
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("mass_assign: %d POST forms queued for privilege-field injection (session verified)", len(forms)))

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for action, fields := range forms {
		if !massActionRe.MatchString(action) {
			continue
		}
		action, fields := action, fields
		g.Go(func() error { return massAssignProbe(gctx, mc, action, fields) })
	}
	return g.Wait()
}

func massAssignProbe(ctx context.Context, mc *core.ModuleContext, action string, fields []string) error {
	// benign submit: the form exactly as the page sends it
	benign := url.Values{}
	for _, f := range fields {
		benign.Set(f, "test-rmw")
	}
	benignResp, err := mc.FetchScopedForm(ctx, action, benign)
	if err != nil {
		return nil
	}

	for _, pf := range privilegeFields {
		if !mc.CanRequest(ctx) {
			return nil
		}
		kv := strings.SplitN(pf, "=", 2)
		enriched := url.Values{}
		for k, vs := range benign {
			enriched[k] = vs
		}
		enriched.Set(kv[0], kv[1])
		resp, err := mc.FetchScopedForm(ctx, action, enriched)
		if err != nil {
			continue
		}
		// signals: accepted (2xx where benign failed), or the privilege
		// value echoed back in the response
		privilegeEcho := strings.Contains(strings.ToLower(resp.Body), kv[0]) &&
			!strings.Contains(strings.ToLower(benignResp.Body), kv[0])
		accepted := benignResp.Status >= 400 && resp.Status < 300
		if !privilegeEcho && !accepted {
			continue
		}
		signal := "privilege field echoed in the response"
		if accepted {
			signal = fmt.Sprintf("submit accepted with %d where the benign submit failed (%d)", resp.Status, benignResp.Status)
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("mass_assign: %s — extra field %q accepted: %s", action, pf, signal))
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Possible mass assignment — %s accepts %s", action, pf),
			Severity: core.SevHigh,
			Asset:    action, URL: action, Kind: "mass-assign:" + kv[0],
			Description: fmt.Sprintf("Appending %q to the legitimate form submit was accepted (%s). If the server binds request fields to the model without a field allowlist, a user can grant themselves privileges. Verify the field actually changed server-side state.", pf, signal),
			Remediation: "Bind only allowlisted fields to the model; never copy request parameters into privileged attributes.",
			Prior:       0.6,
			Baseline:    benignResp, Payload: resp,
			Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScopedForm(rctx, action, enriched) },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s binds request fields to the model without an allowlist", action),
				fmt.Sprintf("observation: enriched submit (with %s) accepted — %s", pf, signal),
				"conclusion: mass-assignment surface — confirm the privilege changed server-side",
			},
		})
	}
	return nil
}
