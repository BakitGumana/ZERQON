package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Session examines session cookies across all fetched pages: session-named
// cookies that live too long, or are served without flags on any endpoint
// (the headers module only inspects the homepage).
type Session struct{}

func (Session) Name() string       { return "session" }
func (Session) MinMode() core.Mode { return core.ModeSafe }

// sessionNames are cookie names that indicate session identifiers.
var sessionNames = []string{"session", "sess", "sessionid", "jsessionid", "phpsessionid", "phpsessid", "aspsessionid", "sid", "token", "auth", "laravel_session", "connect.sid", "remember"}

func isSessionCookie(name string) bool {
	low := strings.ToLower(name)
	for _, s := range sessionNames {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

func (Session) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	pages := mc.Shared.Pages()
	if len(pages) == 0 {
		pages = []string{base}
	}
	if len(pages) > 20 {
		pages = pages[:20]
	}
	seenCookie := map[string]bool{}
	for _, page := range pages {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := mc.FetchScoped(ctx, page)
		if err != nil {
			continue
		}
		for _, raw := range resp.Headers.Values("Set-Cookie") {
			name := raw
			if i := strings.Index(raw, "="); i > 0 {
				name = raw[:i]
			}
			key := name
			if seenCookie[key] || !isSessionCookie(name) {
				continue
			}
			seenCookie[key] = true
			low := strings.ToLower(raw)
			// flags live in the attribute section after the first ';' —
			// the cookie NAME or VALUE containing "secure"/"httponly" must
			// not count as the flag being present
			attrs := low
			if i := strings.Index(low, ";"); i >= 0 {
				attrs = low[i:]
			}

			// long-lived session cookie: weeks or years, not minutes
			longLived := strings.Contains(low, "max-age=") && !expiresSoon(low)
			if longLived {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       "Long-lived session cookie — " + name,
					Severity:    core.SevMedium,
					Asset:       page,
					URL:         page,
					Kind:        "session-long-lived:" + strings.ToLower(name),
					Description: "The session cookie " + name + " is set with a long lifetime, so a stolen token stays valid for weeks or longer. Remember-me cookies should carry less privilege than the session.",
					Remediation: "Use short session lifetimes with server-side expiry and rotation on privilege changes.",
					Prior:       0.6, Deterministic: true,
					Payload: &core.Probe{Status: resp.Status, Body: raw[:minLen(len(raw), 200)]},
				}); err != nil {
					return err
				}
			}

			// flags on session cookies specifically (medium regardless of page)
			if !strings.Contains(attrs, "secure") || !strings.Contains(attrs, "httponly") {
				brain.Reason(mc, "conclusion", "session: cookie "+name+" served without Secure/HttpOnly on "+page+" — session theft is trivial with any XSS or HTTP downgrade")
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       "Session cookie " + name + " missing security flags",
					Severity:    core.SevMedium,
					Asset:       page,
					URL:         page,
					Kind:        "session-flags:" + strings.ToLower(name),
					Description: "The session cookie " + name + " is served without the Secure and/or HttpOnly attribute on " + page + ". Session theft becomes trivial with any XSS or HTTP downgrade.",
					Remediation: "Set Secure; HttpOnly; SameSite=Lax on all session cookies.",
					Prior:       0.75, Deterministic: true,
					Payload: &core.Probe{Status: resp.Status, Body: raw[:minLen(len(raw), 200)]},
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// expiresSoon reports whether the cookie's Max-Age is small (minutes range).
// Parsing is deliberately loose: we only need an order of magnitude.
func expiresSoon(low string) bool {
	const marker = "max-age="
	i := strings.Index(low, marker)
	if i < 0 {
		return false // session cookie (no lifetime) is fine to flag via flags check only
	}
	v := 0
	for _, c := range low[i+len(marker):] {
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + int(c-'0')
	}
	return v < 3600 // under an hour: acceptable session lifetime
}
