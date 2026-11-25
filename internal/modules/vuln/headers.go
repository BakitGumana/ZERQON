package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Headers checks required security headers and cookie flags — with page
// context: a JSON API endpoint does not need CSP or framing protection,
// and cookie-flag findings on session cookies belong to the session
// module (which reasons about them more deeply). Duplicating them here
// was one finding reported twice.
type Headers struct{}

func (Headers) Name() string       { return "headers" }
func (Headers) MinMode() core.Mode { return core.ModeSafe }

type headerCheck struct {
	name      string
	header    string
	severity  core.Severity
	httpsOnly bool
	desc      string
	htmlOnly  bool // browser-page concerns; meaningless on JSON/file responses
}

var headerChecks = []headerCheck{
	{"Strict-Transport-Security missing", "Strict-Transport-Security", core.SevMedium, true,
		"HSTS forces browsers onto HTTPS, preventing downgrade and cookie-hijack attacks.", false},
	{"Content-Security-Policy missing", "Content-Security-Policy", core.SevMedium, false,
		"CSP limits what scripts a page may load, blunting XSS impact.", true},
	{"X-Frame-Options missing", "X-Frame-Options", core.SevLow, false,
		"Without framing protection the page can be clickjacked.", true},
	{"X-Content-Type-Options missing", "X-Content-Type-Options", core.SevLow, false,
		"MIME sniffing can turn user content into executable content.", false},
	{"Referrer-Policy missing", "Referrer-Policy", core.SevInfo, false,
		"Referrer leakage may expose URLs containing tokens.", true},
	{"Permissions-Policy missing", "Permissions-Policy", core.SevInfo, false,
		"Browser feature access is unrestricted.", true},
}

// isHTMLResponse decides whether header findings for browser pages apply.
func isHTMLResponse(ct string) bool {
	low := strings.ToLower(ct)
	if low == "" {
		return true // absent content-type on an HTML-serving site: assume HTML
	}
	return strings.Contains(low, "text/html") || strings.Contains(low, "application/xhtml")
}

// cspGap describes one weakness in a present Content-Security-Policy.
type cspGap struct {
	id       string
	title    string
	severity core.Severity
	desc     string
	rem      string
}

// cspGaps parses the policy and returns its concrete weaknesses. Directive
// matching follows the CSP spec: script-src overrides default-src for
// scripts, so unsafe-inline in EITHER governs. xfoPresent suppresses the
// framing gap (X-Frame-Options already covers it).
func cspGaps(policy string, xfoPresent bool) []cspGap {
	directives := map[string][]string{}
	for _, raw := range strings.Split(policy, ";") {
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(raw)))
		if len(fields) == 0 {
			continue
		}
		directives[fields[0]] = fields[1:]
	}
	scriptSrc := func() []string {
		if v, ok := directives["script-src"]; ok {
			return v
		}
		return directives["default-src"]
	}
	var out []cspGap
	scriptValues := scriptSrc()

	hasUnsafeInline := false
	hasUnsafeEval := false
	for _, v := range scriptValues {
		if strings.Contains(v, "unsafe-inline") {
			hasUnsafeInline = true
		}
		if strings.Contains(v, "unsafe-eval") {
			hasUnsafeEval = true
		}
	}
	if hasUnsafeInline {
		out = append(out, cspGap{
			id: "unsafe-inline", title: "CSP allows inline scripts (unsafe-inline)",
			severity: core.SevMedium,
			desc:     "The content security policy permits inline <script> execution (unsafe-inline in script-src or default-src). Injected script tags run - the policy provides no protection against the XSS classes it exists to blunt.",
			rem:      "Replace unsafe-inline with nonce- or hash-based script sources.",
		})
	}
	if hasUnsafeEval {
		out = append(out, cspGap{
			id: "unsafe-eval", title: "CSP allows eval (unsafe-eval)",
			severity: core.SevMedium,
			desc:     "The policy permits eval()/new Function(). Template and framework sinks that build code from strings become exploitable where the policy would otherwise stop them.",
			rem:      "Remove unsafe-eval; refactor code paths that require dynamic evaluation.",
		})
	}
	if len(scriptValues) == 0 {
		out = append(out, cspGap{
			id: "no-script-src", title: "CSP has no script-src or default-src",
			severity: core.SevLow,
			desc:     "The policy regulates other resources but says nothing about scripts - injected script tags load from any origin, so the CSP does not restrict the highest-impact injection surface.",
			rem:      "Add a default-src or script-src directive with a restrictive source list.",
		})
	}
	if _, hasFrameAncestors := directives["frame-ancestors"]; !hasFrameAncestors && !xfoPresent {
		out = append(out, cspGap{
			id: "no-frame-ancestors", title: "CSP without frame-ancestors (framing protection gap)",
			severity: core.SevLow,
			desc:     "The policy does not restrict who may frame this page and no X-Frame-Options fallback exists elsewhere in the response - clickjacking protection depends on nothing. (Only reported when X-Frame-Options is also absent.)",
			rem:      "Add frame-ancestors 'none' or a strict allowlist; keep X-Frame-Options for legacy clients.",
		})
	}
	return out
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
	isHTML := isHTMLResponse(probe.Headers.Get("Content-Type"))
	if !isHTML {
		brain.Reason(mc, "belief", "headers: root responds "+probe.Headers.Get("Content-Type")+" (not HTML) — page-only headers (CSP, X-Frame-Options, Referrer-Policy) are not meaningful here and are skipped")
	}

	for _, hc := range headerChecks {
		if probe.Headers.Get(hc.header) != "" {
			continue
		}
		if hc.httpsOnly && !isHTTPS {
			continue
		}
		if hc.htmlOnly && !isHTML {
			continue // API/file responses: browser-page headers do not apply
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

	// CSP gap analysis (v4 E1, register partial-7 "cors_csp"): a present CSP
	// is not automatically a working CSP. unsafe-inline/unsafe-eval gut the
	// script protections; a policy with no default-src/script-src leaves the
	// injection surface open; framing needs frame-ancestors once XFO is gone.
	if isHTML {
		if csp := probe.Headers.Get("Content-Security-Policy"); csp != "" {
			xfoPresent := probe.Headers.Get("X-Frame-Options") != ""
			for _, gap := range cspGaps(csp, xfoPresent) {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:         gap.title,
					Severity:      gap.severity,
					Asset:         "/",
					URL:           base,
					Kind:          "csp-gap:" + gap.id,
					Description:   gap.desc,
					Remediation:   gap.rem,
					Deterministic: true,
					Prior:         0.7,
					Baseline:      &core.Probe{Status: 200, Body: ""},
					Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: ""},
					Reasoning: []string{
						"observation: CSP present - parsing directives",
						"conclusion: " + gap.id + " weakens the policy",
					},
				}); err != nil {
					return err
				}
			}
		}
	}

	// Cookie flags — non-session cookies only (the session module owns
	// session-named cookies and reports them with deeper reasoning)
	for _, c := range probe.Headers.Values("Set-Cookie") {
		low := strings.ToLower(c)
		name := c
		if i := strings.Index(c, "="); i > 0 {
			name = c[:i]
		}
		if isSessionCookie(name) {
			continue
		}
		for _, f := range []struct{ flag, sev, kind, rem string }{
			{"secure", string(core.SevMedium), "cookie-no-secure", "Set the Secure attribute so the cookie is never sent over HTTP."},
			{"httponly", string(core.SevMedium), "cookie-no-httponly", "Set HttpOnly so JavaScript cannot read the cookie."},
			{"samesite", string(core.SevLow), "cookie-no-samesite", "Set SameSite=Lax or Strict to blunt CSRF."},
		} {
			// flags live in the attribute section, after the first ';'
			attrs := low
			if i := strings.Index(low, ";"); i >= 0 {
				attrs = low[i:]
			}
			if !strings.Contains(attrs, strings.ToLower(f.flag)) {
				sev := f.sev
				note := ""
				if f.flag == "secure" && !isHTTPS {
					// on a plain-HTTP site the Secure attribute is moot —
					// the transport itself is the bigger problem
					sev = string(core.SevLow)
					note = " (the site itself serves plain HTTP — Secure alone would not help)"
				}
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:         "Cookie " + name + " missing " + f.flag,
					Severity:      core.Severity(sev),
					Asset:         "/",
					URL:           base,
					Kind:          f.kind + ":" + strings.ToLower(name),
					Description:   "The " + name + " cookie is served without the " + f.flag + " attribute." + note,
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
