package vuln

import (
	"context"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// CSRF scans crawled pages for POST forms that lack a CSRF token — with
// judgment about which forms actually matter: a login or state-changing
// form without a token is a real finding; a bare search form is noise
// (nothing to forge); and on a target with no session at all there is
// nothing to ride, so severity drops honestly.
type CSRF struct{}

func (CSRF) Name() string       { return "csrf" }
func (CSRF) MinMode() core.Mode { return core.ModeSafe }

var (
	formRe      = regexp.MustCompile(`(?is)<form\b[^>]*>(.*?)</form>`)
	actionRe    = regexp.MustCompile(`(?i)action\s*=\s*["']?([^"'>\s]+)`)
	methodRe    = regexp.MustCompile(`(?i)method\s*=\s*["']?(post)`)
	csrfInputRe = regexp.MustCompile(`(?i)<input[^>]+name=["']?[^"'\s>]*(csrf|_token|authenticity_token|xsrf|anticsrf|token)[^"'\s>]*["']?`)
	// forms that actually DO something worth forging
	stateActionRe  = regexp.MustCompile(`(?i)(delete|update|create|edit|remove|admin|user|account|settings|order|checkout|pay|transfer|password|email|role|profile|import|upload|invite|approve)`)
	credentialRe   = regexp.MustCompile(`(?i)<input[^>]+type=["']?(password|email)`)
	benignActionRe = regexp.MustCompile(`(?i)(search|filter|query|find|newsletter|subscribe|contact|vote)`)
)

func (CSRF) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	// session context: CSRF protection matters when there is a session to
	// ride. No session cookies observed and no working credentials → the
	// attacker has nothing to leverage, severity drops to low.
	hasSession := false
	if b := mc.Shared.Brain(); b != nil {
		hasSession = b.Auth.LoggedIn || len(b.Auth.CookieNames) > 0
		if !hasSession {
			brain.Reason(mc, "belief", "csrf: no session cookies observed and no working credentials — cross-site requests ride nothing, findings will be low severity")
		}
	}
	// scan the homepage plus crawled pages
	pages := mc.Shared.Pages()
	if len(pages) == 0 {
		pages = []string{base}
	}
	if len(pages) > 25 {
		pages = pages[:25]
	}
	for _, page := range pages {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := mc.FetchScoped(ctx, page)
		if err != nil {
			continue
		}
		// page-level signal: a meta CSRF token means JS-managed forms are covered
		hasMetaToken := strings.Contains(strings.ToLower(resp.Body), `name="csrf-token"`) ||
			strings.Contains(strings.ToLower(resp.Body), `name="csrf"`)
		for _, m := range formRe.FindAllStringSubmatch(resp.Body, -1) {
			inner := m[1]
			if !methodRe.MatchString(m[0]) {
				continue // GET forms are out of scope
			}
			if csrfInputRe.MatchString(inner) || hasMetaToken {
				continue
			}
			action := "/"
			if am := actionRe.FindStringSubmatch(m[0]); am != nil {
				action = am[1]
			}
			sev, why := csrfJudgment(action, inner, hasSession)
			if sev == "" {
				brain.Reason(mc, "suppressed", "csrf: form "+action+" on "+page+" is a benign form (search/subscribe class) — nothing state-changing to forge")
				continue
			}
			brain.Reason(mc, "conclusion", "csrf: form "+action+" on "+page+" lacks a token — "+why)
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "POST form without CSRF protection — " + action,
				Severity:    sev,
				Asset:       page,
				URL:         page,
				Kind:        "csrf-missing",
				Description: "A state-changing form posts without a CSRF token (" + why + "), so another site can submit it as an authenticated user (login CSRF included).",
				Remediation: "Add a per-session CSRF token to all POST forms and verify it server-side; set SameSite cookies as a second layer.",
				Prior:       0.65, Deterministic: true,
				Payload: &core.Probe{Status: resp.Status, Body: m[0][:minLen(len(m[0]), 300)]},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// csrfJudgment decides whether an unprotected POST form is worth reporting
// and at what severity. Empty = skip entirely.
func csrfJudgment(action, inner string, hasSession bool) (core.Severity, string) {
	switch {
	case credentialRe.MatchString(inner):
		// login/registration forms: login CSRF attacks the account itself
		if hasSession {
			return core.SevMedium, "credential form (login CSRF)"
		}
		return core.SevLow, "credential form but the scan has no session to ride"
	case stateActionRe.MatchString(action):
		if hasSession {
			return core.SevMedium, "state-changing action"
		}
		return core.SevLow, "state-changing action but the scan has no session to ride"
	case benignActionRe.MatchString(action):
		return "", "" // search/newsletter class: nothing to forge
	default:
		// unknown purpose: report low — manual review decides
		return core.SevLow, "purpose unclear from the form, manual review advised"
	}
}
