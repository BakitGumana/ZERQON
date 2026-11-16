package vuln

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// HeaderRefl probes two trust-boundary classes most scanners skip:
//  1. Reflected request headers — a Referer/X-Forwarded-For value echoed
//     into the page is a stored/queued XSS surface admins often view.
//  2. IP-trust bypass — admin paths that answer 200 when
//     X-Forwarded-For: 127.0.0.1 is claimed, but 403 without it: the app
//     trusts client-supplied proxy headers for access control.
type HeaderRefl struct{}

func (HeaderRefl) Name() string       { return "header_reflection" }
func (HeaderRefl) MinMode() core.Mode { return core.ModeActive }

const reflMarker = "rmwhdr7q2"

func (HeaderRefl) Run(ctx context.Context, mc *core.ModuleContext) error {
	pages := mc.Shared.Pages()
	if len(pages) == 0 {
		pages = []string{mc.Settings.Target}
	}
	if len(pages) > 10 {
		pages = pages[:10]
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, page := range pages {
		page := page
		g.Go(func() error { return headerReflProbe(gctx, mc, page) })
	}
	// IP-trust bypass on admin-ish paths (inside the group: no fire-and-forget)
	adminPaths := mc.Shared.Pages()
	for _, page := range adminPaths {
		page := page
		if strings.Contains(strings.ToLower(page), "admin") {
			g.Go(func() error { return ipTrustProbe(gctx, mc, page) })
		}
	}
	return g.Wait()
}

func headerReflProbe(ctx context.Context, mc *core.ModuleContext, page string) error {
	if !mc.CanRequest(ctx) {
		return nil
	}
	resp, err := mc.FetchScopedHeaders(ctx, page, map[string]string{
		"Referer":         "https://evil-rmw.example/" + reflMarker,
		"X-Forwarded-For": reflMarker,
		"User-Agent":      mc.Settings.UserAgent + " " + reflMarker,
	})
	if err != nil {
		return nil
	}
	reflectedIn := ""
	if idx := strings.Index(resp.Body, reflMarker); idx >= 0 {
		// which header's value made it in? approximate by looking around
		reflectedIn = "response body"
		_ = idx
	}
	for _, h := range []string{"X-Forwarded-For", "Referer"} {
		if strings.Contains(resp.Headers.Get(h), reflMarker) {
			reflectedIn += " and " + h + " echo"
		}
	}
	if reflectedIn == "" {
		return nil
	}
	brain.Reason(mc, "conclusion", fmt.Sprintf("header_reflection: %s — injected header values are reflected in %s; header content reaches the page/headers unfiltered", page, reflectedIn))
	return mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("Request headers reflected — %s", shortURL(page)),
		Severity: core.SevLow,
		Asset:    page, URL: page, Kind: "header-reflection",
		Description: fmt.Sprintf("The Referer / X-Forwarded-For header values are reflected in %s. Header reflections become XSS where admins view logs/analytics panels (stored vector), and reveal header-based logic worth probing.", reflectedIn),
		Remediation: "Treat header values as untrusted input: encode before output, never make access decisions from client-supplied headers.",
		Prior:       0.6,
		Payload:     resp,
		Reasoning: []string{
			"hypothesis: header values may reach the response unfiltered",
			fmt.Sprintf("observation: canary %q reflected in %s", reflMarker, reflectedIn),
			"conclusion: header content reaches output — stored XSS surface where admins view it",
		},
	})
}

// ipTrustProbe: the human check — does claiming to be localhost open the
// admin path?
func ipTrustProbe(ctx context.Context, mc *core.ModuleContext, adminPath string) error {
	if !mc.CanRequest(ctx) {
		return nil
	}
	base, err := mc.FetchScopedHeaders(ctx, adminPath, nil)
	if err != nil {
		return nil
	}
	if base.Status != 403 && base.Status != 401 {
		return nil // admin path is already open: not a trust-bypass signal
	}
	if !mc.CanRequest(ctx) {
		return nil
	}
	trusted, err := mc.FetchScopedHeaders(ctx, adminPath, map[string]string{
		"X-Forwarded-For": "127.0.0.1",
		"X-Real-IP":       "127.0.0.1",
		"X-Original-URL":  adminPath,
	})
	if err != nil {
		return nil
	}
	if trusted.Status != 200 {
		brain.Reason(mc, "belief", fmt.Sprintf("header_reflection: %s — X-Forwarded-For: 127.0.0.1 answered %d, no trust bypass", adminPath, trusted.Status))
		return nil
	}
	brain.Reason(mc, "conclusion", fmt.Sprintf("header_reflection: %s — 403 without X-Forwarded-For: 127.0.0.1, 200 WITH it: client-supplied header gates access", adminPath))
	return mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("IP trust bypass via X-Forwarded-For — %s", shortURL(adminPath)),
		Severity: core.SevHigh,
		Asset:    adminPath, URL: adminPath, Kind: "ip-trust-bypass",
		Description: fmt.Sprintf("The path answers %d normally but 200 when X-Forwarded-For: 127.0.0.1 is claimed. Access control trusts a client-supplied header — any attacker can claim to be localhost.", base.Status),
		Remediation: "Never make authorization decisions from client-supplied headers (X-Forwarded-For, X-Real-IP); use network-level controls or authentication.",
		Prior:       0.85,
		Baseline:    base, Payload: trusted,
		Resend: func(rctx context.Context) (*core.Probe, error) {
			return mc.FetchScopedHeaders(rctx, adminPath, map[string]string{"X-Forwarded-For": "127.0.0.1"})
		},
		Reasoning: []string{
			"hypothesis: proxy headers may be trusted for access control on admin paths",
			fmt.Sprintf("observation: %s answered %d anonymous but 200 with X-Forwarded-For: 127.0.0.1", adminPath, base.Status),
			"conclusion: client-supplied header gates access — bypass confirmed by differential",
		},
	})
}
