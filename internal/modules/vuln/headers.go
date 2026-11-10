package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Headers checks required security headers and cookie flags. Missing
// headers are deterministic candidates — one observation is conclusive.
type Headers struct{}

func (Headers) Name() string       { return "headers" }
func (Headers) MinMode() core.Mode { return core.ModeSafe }

type headerCheck struct {
	name      string
	header    string
	severity  core.Severity
	httpsOnly bool
	desc      string
}

var headerChecks = []headerCheck{
	{"Strict-Transport-Security missing", "Strict-Transport-Security", core.SevMedium, true,
		"HSTS forces browsers onto HTTPS, preventing downgrade and cookie-hijack attacks."},
	{"Content-Security-Policy missing", "Content-Security-Policy", core.SevMedium, false,
		"CSP limits what scripts a page may load, blunting XSS impact."},
	{"X-Frame-Options missing", "X-Frame-Options", core.SevLow, false,
		"Without framing protection the page can be clickjacked."},
	{"X-Content-Type-Options missing", "X-Content-Type-Options", core.SevLow, false,
		"MIME sniffing can turn user content into executable content."},
	{"Referrer-Policy missing", "Referrer-Policy", core.SevInfo, false,
		"Referrer leakage may expose URLs containing tokens."},
	{"Permissions-Policy missing", "Permissions-Policy", core.SevInfo, false,
		"Browser feature access is unrestricted."},
}

func (Headers) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	probe, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}
	isHTTPS := strings.HasPrefix(base, "https://")

	for _, hc := range headerChecks {
		if probe.Headers.Get(hc.header) != "" {
			continue
		}
		if hc.httpsOnly && !isHTTPS {
			continue
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         hc.name,
			Severity:      hc.severity,
			Asset:         "/",
			URL:           base,
			Kind:          "missing-header:" + strings.ToLower(hc.header),
			Description:   hc.desc,
			Remediation:   "Set the " + hc.header + " response header.",
			Deterministic: true,
			Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: ""},
		}); err != nil {
			return err
		}
	}

	// Cookie flags
	for _, c := range probe.Headers.Values("Set-Cookie") {
		low := strings.ToLower(c)
		name := c
		if i := strings.Index(c, "="); i > 0 {
			name = c[:i]
		}
		for _, f := range []struct{ flag, sev, kind, rem string }{
			{"secure", string(core.SevMedium), "cookie-no-secure", "Set the Secure attribute so the cookie is never sent over HTTP."},
			{"httponly", string(core.SevMedium), "cookie-no-httponly", "Set HttpOnly so JavaScript cannot read the cookie."},
			{"samesite", string(core.SevLow), "cookie-no-samesite", "Set SameSite=Lax or Strict to blunt CSRF."},
		} {
			if !strings.Contains(low, strings.ToLower(f.flag)) {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:         "Cookie " + name + " missing " + f.flag,
					Severity:      core.Severity(f.sev),
					Asset:         "/",
					URL:           base,
					Kind:          f.kind + ":" + strings.ToLower(name),
					Description:   "The " + name + " cookie is served without the " + f.flag + " attribute.",
					Remediation:   f.rem,
					Deterministic: true,
					Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: ""},
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
