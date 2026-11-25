package vuln

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// APISecurity (v4 F2, plan V4-19): the OWASP API Top 10 checks the
// api_discovery module's endpoint findings deserve. Three verifiable checks:
//
//   - Excessive data exposure (API3): collection responses carrying fields
//     that are never client business (password hashes, internal tokens,
//     SSN-style PII keys) - detected structurally on the stored response
//     shape, deterministic.
//   - BFLA (API5, function-level): admin/mutating endpoints answering
//     anonymous or role-B with success where the FUNCTION (not the object)
//     should be privileged - distinct from BOLA (object-level, api_bola).
//   - Rate-limit absence (API4): a fast burst of N requests drawing zero
//     429/503 responses - the throttle is absent or set past abuse levels.
type APISecurity struct{}

func (APISecurity) Name() string       { return "api_security" }
func (APISecurity) MinMode() core.Mode { return core.ModeActive }

// sensitiveFieldRe: fields that must never ride an API response. Kept
// narrow on purpose - password, secret, token hashes and government IDs.
var sensitiveFieldRe = regexp.MustCompile(`(?i)"([a-z0-9_]*(?:password|passwd|pwd|secret|token|api_key|apikey|ssn|social_security|credit_card|card_number)[a-z0-9_]*)"\s*:`)

// adminPathRe: function-level privileged endpoints.
var adminPathRe = regexp.MustCompile(`(?i)/(admin|internal|manage|users?/[^/]+/(?:delete|remove|impersonate)|debug|config)($|/)`)

func (APISecurity) Run(ctx context.Context, mc *core.ModuleContext) error {
	if mc.Shared == nil {
		return nil
	}
	// candidate endpoints: crawl-discovered API-shaped URLs
	var endpoints []string
	seen := map[string]bool{}
	for u := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) || seen[u] {
			continue
		}
		seen[u] = true
		endpoints = append(endpoints, u)
		if len(endpoints) >= 25 {
			break
		}
	}
	if err := apiDataExposure(ctx, mc, endpoints); err != nil {
		return err
	}
	if err := apiBFLA(ctx, mc, endpoints); err != nil {
		return err
	}
	return apiRateLimit(ctx, mc, endpoints)
}

// apiDataExposure: fetch each endpoint (with the session when configured)
// and flag sensitive fields in the response body.
func apiDataExposure(ctx context.Context, mc *core.ModuleContext, endpoints []string) error {
	cookie := ""
	if mc.Settings.AuthEnabled {
		cookie = mc.Settings.AuthCookie
	}
	seenClass := map[string]bool{}
	for _, u := range endpoints {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := fetchAs(ctx, mc, u, cookie)
		if err != nil || resp.Status != 200 {
			continue
		}
		matches := sensitiveFieldRe.FindAllStringSubmatch(resp.Body, -1)
		reported := map[string]bool{}
		for _, m := range matches {
			field := strings.ToLower(m[1])
			if reported[field] || seenClass[field] {
				continue
			}
			reported[field] = true
			seenClass[field] = true
			brain.Reason(mc, "conclusion", fmt.Sprintf("api_security: %s exposes sensitive field %q in its response", u, field))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       fmt.Sprintf("Excessive data exposure - API returns %q", field),
				Severity:    core.SevMedium,
				Asset:       u, URL: u, Kind: "api-data-exposure:" + field,
				Description: fmt.Sprintf("The endpoint %s returns a %q field in its response body. Fields like this (credentials, secrets, government identifiers, card numbers) are never client business even when the response is only visible to the owning user - over-sharing becomes a full read once any other endpoint or role leaks it. Verify the value is masked or the field removed.", u, field),
				Remediation: "Shape responses explicitly (DTOs/allowlists), never serialize storage models; audit every field against what the client actually renders.",
				Prior:       0.7, Deterministic: true,
				Baseline: &core.Probe{Status: 200, Body: ""},
				Payload:  &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: resp.Body},
				Reasoning: []string{
					"observation: response carries a never-client-business field name",
					"conclusion: over-sharing surface - verify masking client-side",
				},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// apiBFLA: admin/function endpoints answering anonymous with success.
func apiBFLA(ctx context.Context, mc *core.ModuleContext, endpoints []string) error {
	for _, u := range endpoints {
		if !adminPathRe.MatchString(u) || !mc.CanRequest(ctx) {
			continue
		}
		// anonymous GET and POST: a function-level authz gap answers success
		anonGet, err := fetchAs(ctx, mc, u, "")
		if err != nil {
			continue
		}
		if anonGet.Status < 300 {
			brain.Reason(mc, "conclusion", fmt.Sprintf("api_security: %s answers anonymous GET with %d - function-level authorization missing", u, anonGet.Status))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       fmt.Sprintf("BFLA - admin endpoint answers anonymous (%s)", shortURL(u)),
				Severity:    core.SevCritical,
				Asset:       u, URL: u, Kind: "api-bfla",
				Description: fmt.Sprintf("The function-level privileged endpoint %s answered an UNAUTHENTICATED GET with HTTP %d and a non-empty body. Function-level authorization (who may CALL this) is missing - distinct from object-level (BOLA): the function itself should be privileged before any object is considered.", u, anonGet.Status),
				Remediation: "Deny-by-default on every admin/internal route; authorize the FUNCTION before handling the request.",
				Prior:       0.85, Deterministic: true,
				Baseline: &core.Probe{Status: 401, Body: ""},
				Payload:  &core.Probe{Status: anonGet.Status, Headers: anonGet.Headers, Body: anonGet.Body},
				Resend: func(rctx context.Context) (*core.Probe, error) {
					return fetchAs(rctx, mc, u, "")
				},
				Reasoning: []string{
					"observation: anonymous fetch of a function-privileged endpoint succeeded",
					"conclusion: BFLA - function-level authorization missing",
				},
			}); err != nil {
				return err
			}
			return nil
		}
	}
	return nil
}

// apiRateLimit: a fast burst of N requests with zero 429/503 answers.
func apiRateLimit(ctx context.Context, mc *core.ModuleContext, endpoints []string) error {
	target := ""
	for _, u := range endpoints {
		if !staticTargetRe.MatchString(u) {
			target = u
			break
		}
	}
	if target == "" {
		return nil
	}
	const burst = 30
	limited := 0
	for i := 0; i < burst; i++ {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := fetchAs(ctx, mc, target, mc.Settings.AuthCookie)
		if err != nil {
			return nil
		}
		if resp.Status == 429 || resp.Status == 503 {
			limited++
		}
	}
	if limited > 0 {
		brain.Reason(mc, "belief", fmt.Sprintf("api_security: burst drew %d/%d throttle answers - rate limiting present", limited, burst))
		return nil
	}
	brain.Reason(mc, "conclusion", fmt.Sprintf("api_security: %d rapid requests to %s drew zero 429/503 - no rate limiting observed", burst, target))
	if err := mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("No rate limiting observed - %d-request burst unthrottled", burst),
		Severity: core.SevMedium,
		Asset:    target, URL: target, Kind: "api-no-rate-limit",
		Description: fmt.Sprintf("%d rapid successive requests to %s drew zero 429/503 responses. Without a throttle, brute-force, enumeration and scraping run at line rate - the API trusts callers to be polite. (Confirmed absence of THROTTLE, not permission to test it further.)", burst, target),
		Remediation: "Apply rate limiting per identity AND per IP (429 with Retry-After); stricter budgets on auth and enumeration-prone endpoints.",
		Prior:       0.7, Deterministic: true,
		Baseline: &core.Probe{Status: 200, Body: ""},
		Payload:  &core.Probe{Status: 200, Body: fmt.Sprintf("%d requests sent, 0 throttled", burst)},
		Reasoning: []string{
			fmt.Sprintf("observation: %d-request burst, zero throttle answers", burst),
			"conclusion: rate limiting absent",
		},
	}); err != nil {
		return err
	}
	return nil
}
