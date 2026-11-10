package vuln

import (
	"context"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// CSRF scans crawled pages for POST forms that lack a CSRF token field
// or anti-CSRF evidence (token input, meta token used by a JS framework).
type CSRF struct{}

func (CSRF) Name() string       { return "csrf" }
func (CSRF) MinMode() core.Mode { return core.ModeSafe }

var (
	formRe      = regexp.MustCompile(`(?is)<form\b[^>]*>(.*?)</form>`)
	actionRe    = regexp.MustCompile(`(?i)action\s*=\s*["']?([^"'>\s]+)`)
	methodRe    = regexp.MustCompile(`(?i)method\s*=\s*["']?(post)`)
	csrfInputRe = regexp.MustCompile(`(?i)<input[^>]+name=["']?[^"'\s>]*(csrf|_token|authenticity_token|xsrf|anticsrf|token)[^"'\s>]*["']?`)
)

func (CSRF) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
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
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "POST form without CSRF protection — " + action,
				Severity:    core.SevMedium,
				Asset:       page,
				URL:         page,
				Kind:        "csrf-missing",
				Description: "A state-changing form posts without a CSRF token, so another site can submit it as an authenticated user (login CSRF included).",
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
