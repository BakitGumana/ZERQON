package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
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

	// v4 B2: the probe OWNS the mechanics (single-mutation invariant, one
	// mutation per privilege field on the form surface); the module keeps
	// its domain judgment (which signals mean "accepted").
	send := func(sctx context.Context, req *core.SurfaceRequest) (*core.Probe, error) {
		return mc.FetchScopedForm(sctx, req.URL, parseFormValues(req.FormBody))
	}
	mutations := make([]core.Mutation, 0, len(privilegeFields))
	for _, pf := range privilegeFields {
		kv := strings.SplitN(pf, "=", 2)
		mutations = append(mutations, core.Mutation{Surface: core.SurfaceFormPost, Key: kv[0], Value: kv[1]})
	}
	probe := &detection.DifferentialProbe{
		Base: &core.SurfaceRequest{
			Method:   "POST",
			URL:      action,
			FormBody: benign.Encode(),
		},
		Send:       send,
		RefetchBase: func(rctx context.Context) (*core.Probe, error) {
			return mc.FetchScopedForm(rctx, action, benign) // independent control re-fetch (v4 A3)
		},
		Mutations: mutations,
		Oracle:    detection.OracleStatus,
		Reasoning: []string{
			fmt.Sprintf("hypothesis: %s binds request fields to the model without an allowlist", action),
		},
	}
	results, baseline, err := probe.Run(ctx)
	if err != nil {
		return nil // honest skip: budget exhausted or unreachable (I1)
	}

	for _, r := range results {
		if r.Skipped != "" {
			brain.Reason(mc, "suppressed", fmt.Sprintf("mass_assign: %s field %s skipped: %s", action, r.Mutation.Key, r.Skipped))
			continue
		}
		if !r.Hit {
			continue
		}
		// domain judgment on top of the mechanical result: accepted (2xx
		// where benign failed) or the privilege key echoed only when mutated
		kv0 := r.Mutation.Key
		privilegeEcho := strings.Contains(strings.ToLower(r.Payload.Body), kv0) &&
			!strings.Contains(strings.ToLower(baseline.Body), kv0)
		accepted := baseline.Status >= 400 && r.Payload.Status < 300
		if !privilegeEcho && !accepted {
			brain.Reason(mc, "belief", fmt.Sprintf("mass_assign: %s %s oracle fired but no accept/echo signal - not reported", action, kv0))
			continue
		}
		signal := "privilege field echoed in the response"
		if accepted {
			signal = fmt.Sprintf("submit accepted with %d where the benign submit failed (%d)", r.Payload.Status, baseline.Status)
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("mass_assign: %s - extra field %q accepted: %s", action, r.Mutation.Key, signal))
		enriched := url.Values{}
		for k, vs := range benign {
			enriched[k] = vs
		}
		enriched.Set(r.Mutation.Key, r.Mutation.Value)
		cand := probe.CandidateFor(r, baseline,
			fmt.Sprintf("Possible mass assignment - %s accepts %s", action, r.Mutation.Key),
			core.SevHigh,
			fmt.Sprintf("Appending %q to the legitimate form submit was accepted (%s). If the server binds request fields to the model without a field allowlist, a user can grant themselves privileges. Verify the field actually changed server-side state.", r.Mutation.Key+"="+r.Mutation.Value, signal),
			"Bind only allowlisted fields to the model; never copy request parameters into privileged attributes.",
		)
		cand.Kind = "mass-assign:" + kv0 // stable legacy kind (triage memory continuity)
		cand.Prior = 0.6
		cand.Resend = func(rctx context.Context) (*core.Probe, error) {
			return mc.FetchScopedForm(rctx, action, enriched)
		}
		cand.Reasoning = append(cand.Reasoning,
			fmt.Sprintf("observation: enriched submit (with %s=%s) accepted - %s", r.Mutation.Key, r.Mutation.Value, signal),
			"conclusion: mass-assignment surface - confirm the privilege changed server-side")
		return mc.AddFinding(ctx, cand)
	}
	return nil
}

// parseFormValues decodes a form body back into url.Values (the module's
// client call takes url.Values; the surface layer works on strings).
func parseFormValues(body string) url.Values {
	v, err := url.ParseQuery(strings.TrimSpace(body))
	if err != nil {
		return url.Values{}
	}
	return v
}
