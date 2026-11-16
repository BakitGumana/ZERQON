package vuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// ResetPoison probes password-reset forms for host-header poisoning: when
// the application builds the reset link from request-supplied headers
// (Host, X-Forwarded-Host), an attacker receives the victim's reset token
// at their own host. The response often leaks the composed link (staging,
// debug modes, API resets) — that leak is the deterministic signal.
type ResetPoison struct{}

func (ResetPoison) Name() string       { return "reset_poison" }
func (ResetPoison) MinMode() core.Mode { return core.ModeActive }

const poisonHost = "rmw-poison.example.com"

func (ResetPoison) Run(ctx context.Context, mc *core.ModuleContext) error {
	// find reset-ish pages with an email form
	var targets []string
	for page := range pageSet(mc) {
		low := strings.ToLower(page)
		if strings.Contains(low, "reset") || strings.Contains(low, "forgot") || strings.Contains(low, "recover") {
			targets = append(targets, page)
		}
	}
	if len(targets) == 0 {
		brain.Reason(mc, "suppressed", "reset_poison: no password-reset pages discovered — nothing to probe")
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("reset_poison: %d reset pages — probing Host/X-Forwarded-Host link composition", len(targets)))
	for _, page := range targets {
		if !mc.CanRequest(ctx) {
			return nil
		}
		if err := resetPoisonProbe(ctx, mc, page); err != nil {
			return err
		}
	}
	return nil
}

// pageSet returns the crawled pages as a set.
func pageSet(mc *core.ModuleContext) map[string]bool {
	set := map[string]bool{}
	for _, p := range mc.Shared.Pages() {
		set[p] = true
	}
	return set
}

func resetPoisonProbe(ctx context.Context, mc *core.ModuleContext, page string) error {
	// find the email field shape from the page
	resp, err := mc.FetchScoped(ctx, page)
	if err != nil {
		return nil
	}
	if !strings.Contains(strings.ToLower(resp.Body), "email") {
		return nil
	}

	// submit the reset request with poisoned host headers
	headers := map[string]string{
		"Host":             poisonHost,
		"X-Forwarded-Host": poisonHost,
		"Content-Type":     "application/x-www-form-urlencoded",
	}
	form := url.Values{}
	form.Set("email", "victim@rmw-poison.example.com")
	if _, err := mc.FetchScopedHeaders(ctx, page, nil); err != nil {
		return nil
	}
	poisonResp, err := mc.Client.Do(ctx, "POST", page, []byte(form.Encode()), headers)
	if err != nil {
		return nil
	}
	low := strings.ToLower(poisonResp.Body)
	if !strings.Contains(low, poisonHost) {
		brain.Reason(mc, "suppressed", fmt.Sprintf("reset_poison: %s — poisoned host not reflected in the response; the email channel must be inspected manually to confirm", page))
		return nil
	}
	brain.Reason(mc, "conclusion", fmt.Sprintf("reset_poison: %s — reset link composed from attacker-supplied Host and reflected in the response", page))
	return mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("Password-reset poisoning — %s", shortURL(page)),
		Severity: core.SevHigh,
		Asset:    page, URL: page, Kind: "reset-poisoning",
		Description: "The password-reset flow builds the reset link from the request's Host/X-Forwarded-Host header. Submitting a reset for a victim with a poisoned host sends the reset token to the attacker's domain — full account takeover follows.",
		Remediation: "Build reset links from server-side configuration (a fixed base URL), never from request headers.",
		Prior:       0.8,
		Payload:     poisonResp,
		Reasoning: []string{
			"hypothesis: the reset link is composed from request-supplied host headers",
			fmt.Sprintf("observation: response contains %q after submitting with poisoned Host — the link was built from our header", poisonHost),
			"conclusion: reset tokens can be redirected to an attacker-controlled host — account takeover path",
		},
	})
}
