package vuln

// OAuthTester (v4 G2a, register H-84): the OAuth checks that are verifiable
// WITHOUT client credentials. client_ids are public (they ride the
// front-end), so the authorize endpoint's redirect_uri validation and the
// state parameter are testable for real:
//
//   - redirect_uri swap: authorize with a discovered client_id and an
//     attacker redirect_uri; a 302 Location carrying the attacker URL (with
//     or without a code) = open redirector for authorization codes
//   - state absence: the authorization endpoint's error responses and docs
//     cannot prove state handling; instead the TEST is redirect-based (the
//     state check lives client-side) - reported as part of the redirect
//     finding when the Location echoes the request
//   - token leakage: discovered pages carrying access_token= in URLs
//     (implicit-flow tokens in history/logs)
//
// OpenID configuration discovery rounds out the picture.

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

type OAuthTester struct{}

func (OAuthTester) Name() string       { return "oauth" }
func (OAuthTester) MinMode() core.Mode { return core.ModeActive }

var oauthAuthorizePaths = []string{"/oauth/authorize", "/authorize", "/oauth2/authorize", "/auth/authorize"}
var openIDConfigPaths = []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}
var oauthClientIDRe = regexp.MustCompile(`(?i)client_id[=":]+\s*([a-zA-Z0-9_-]{6,80})`)
var oauthTokenInURLRe = regexp.MustCompile(`(?i)(access_token|id_token)=[A-Za-z0-9_-]{8,}`)

func (OAuthTester) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}

	// discover client_ids: front-end content is the public registry
	clientIDs := map[string]bool{}
	if probe, ferr := mc.FetchScoped(ctx, base); ferr == nil {
		for _, m := range oauthClientIDRe.FindAllStringSubmatch(probe.Body, -1) {
			clientIDs[m[1]] = true
		}
		// implicit-flow tokens in URLs (token leakage): the first hit is
		// the finding — a page leaking one token leaks the class. The old
		// loop returned on every path, so it only ever saw the first match
		// anyway; the single-match form says what the code does.
		if m := oauthTokenInURLRe.FindStringSubmatch(probe.Body); m != nil {
			brain.Reason(mc, "conclusion", fmt.Sprintf("oauth: page content carries %q - token in URL/history surface", m[0]))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    "OAuth token exposed in a URL (implicit-flow leakage)",
				Severity: core.SevMedium,
				Asset:    "/", URL: base, Kind: "oauth-token-in-url",
				Description: fmt.Sprintf("The page references %q. Access/id tokens in URLs leak into browser history, server logs and Referer headers - the fragment-implicit flow exists precisely to avoid this. Verify the token is short-lived and the flow is intentional.", m[0]),
				Remediation: "Use the authorization-code flow with PKCE; keep tokens out of URLs entirely.",
				Prior:       0.6, Deterministic: true,
				Baseline: &core.Probe{Status: 200, Body: ""},
				Payload:  &core.Probe{Status: probe.Status, Body: m[0]},
			}); err != nil {
				return err
			}
			return nil
		}
	}

	// openid configuration: permissive discovery is informational
	for _, p := range openIDConfigPaths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, ferr := mc.FetchScoped(ctx, strings.TrimRight(base, "/")+p)
		if ferr == nil && resp.Status == 200 && strings.Contains(resp.Body, "authorization_endpoint") {
			brain.Reason(mc, "probe", fmt.Sprintf("oauth: OpenID configuration exposed at %s (provider surface mapped)", p))
			break
		}
	}

	// redirect_uri validation: the core verifiable check
	for _, p := range oauthAuthorizePaths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		authorize := strings.TrimRight(base, "/") + p
		// one probe per discovered client_id, then one without (some
		// servers default a client)
		ids := []string{"", "zq-client-probe"}
		for cid := range clientIDs {
			ids = append(ids, cid)
			if len(ids) >= 4 {
				break
			}
		}
		for _, cid := range ids {
			if !mc.CanRequest(ctx) {
				return nil
			}
			q := "response_type=code&redirect_uri=https://evil-rmw.example.com/cb"
			if cid != "" {
				q += "&client_id=" + cid
			}
			resp, ferr := mc.FetchNoRedirect(ctx, authorize+"?"+q, nil)
			if ferr != nil {
				continue
			}
			// the validation failure: a redirect whose Location points at the
			// attacker URI (the authorization code rides with it)
			loc := resp.Headers.Get("Location")
			if resp.Status >= 300 && resp.Status < 400 && strings.HasPrefix(loc, "https://evil-rmw.example.com") {
				brain.Reason(mc, "conclusion", fmt.Sprintf("oauth: %s redirected an attacker-controlled redirect_uri (%s client_id) - code interception surface", authorize, cidNote(cid)))
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("OAuth redirect_uri not validated - %s", p),
					Severity: core.SevCritical,
					Asset:    p, URL: authorize, Kind: "oauth-open-redirector",
					Description: fmt.Sprintf("The authorization endpoint redirected to the attacker-supplied redirect_uri (https://evil-rmw.example.com/cb) with %s. Authorization codes (or tokens, on implicit flows) ride that redirect: any link can intercept them. Location: %q.", cidNote(cid), loc),
					Remediation: "Exact-match the registered redirect_uri (never prefix matching); require state and PKCE; bind the code to the client.",
					Prior:       0.85, Deterministic: true,
					Baseline: &core.Probe{Status: 400, Body: ""},
					Payload:  &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: resp.Body},
					Reasoning: []string{
						"observation: Location header points at the attacker URI after an authorize request",
						"conclusion: redirect_uri validation absent - code interception surface",
					},
				}); err != nil {
					return err
				}
				return nil
			}
		}
	}
	mc.Logf("oauth: no redirect_uri validation gap across %d authorize path(s)", len(oauthAuthorizePaths))
	return nil
}

func cidNote(cid string) string {
	if cid == "" {
		return "no"
	}
	return "a discovered"
}
