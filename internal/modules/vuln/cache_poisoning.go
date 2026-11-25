package vuln

// CachePoisoning (v4 F1, register H-88): unkeyed-header cache poisoning.
// Distinct from cache_deception (path-based, homepage stored under an
// attacker path): here a HEADER the cache does not key on (X-Forwarded-Host
// family) steers generated URLs inside the cached body.
//
// Verified with the dual-fetch oracle:
//  1. poison: cache-busted URL + unkeyed header carrying the canary host
//  2. re-fetch: the SAME busted URL, header REMOVED (the "other user")
//  3. hit: the canary host appears in the re-fetched body - the poisoned
//     representation was stored and served to everyone
//
// The cache buster guarantees the poisoned entry is ours; without it a hit
// could be someone else's cached page.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

type CachePoisoning struct{}

func (CachePoisoning) Name() string       { return "cache_poisoning" }
func (CachePoisoning) MinMode() core.Mode { return core.ModeActive }

// unkeyedHeaders are the classic cache-key omissions.
var unkeyedHeaders = []struct {
	header string
	kind   string
}{
	{"X-Forwarded-Host", "xff-host"},
	{"X-Forwarded-Scheme", "xff-scheme"}, // https->http downgrade steering
	{"X-Original-URL", "x-original-url"},
}

func (CachePoisoning) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	// discover cacheable surfaces: a cacheable header on the root plus any
	// parameter endpoints the crawl saw (cacheable params are the target)
	targets := []string{base}
	for u := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) {
			continue
		}
		targets = append(targets, u)
		if len(targets) >= 12 {
			break
		}
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("cache_poisoning: %d target URL(s) x %d unkeyed header(s), dual-fetch oracle", len(targets), len(unkeyedHeaders)))

	cb := fmt.Sprintf("zqcb%d", time.Now().UnixNano()%1000000)
	var canaryHost string
	// OOB confirmation is optional here: the dual-fetch body reflection is
	// already a three-fetch proof. An OOB canary would strengthen it (the
	// poisoned page causes a client-side fetch to the canary), kept for the
	// OOB module's own scope.
	canaryHost = "zqpoison-" + cb + ".example.invalid"
	if canaryHost == "" {
		// no OOB: use a body-reflection canary host (still verifiable via the
		// dual fetch - the host string must appear in the CLEAN re-fetch)
		canaryHost = "zqpoison-" + cb + ".example.invalid"
	}

	for _, u := range targets {
		busted := u
		if strings.Contains(u, "?") {
			busted = u + "&zqcb=" + cb
		} else {
			busted = u + "?zqcb=" + cb
		}
		for _, h := range unkeyedHeaders {
			if !mc.CanRequest(ctx) {
				return nil
			}
			val := canaryHost
			if h.header == "X-Forwarded-Scheme" {
				val = "httpx" // invalid scheme: poisoned links point nowhere usable, response visible
			}
			if h.header == "X-Original-URL" {
				val = "/zqpoison-" + cb
			}
			// 1. the poisoned request
			poison, err := mc.Client.Do(ctx, "GET", busted, nil, map[string]string{h.header: val})
			if err != nil {
				continue
			}
			if poison.Status >= 400 {
				continue
			}
			// 2. the clean re-fetch: what ANOTHER user receives
			if !mc.CanRequest(ctx) {
				return nil
			}
			clean, err := mc.FetchScoped(ctx, busted)
			if err != nil {
				continue
			}
			needle := val
			if h.header == "X-Forwarded-Scheme" {
				needle = "httpx://"
			}
			if !strings.Contains(clean.Body, needle) {
				continue
			}
			// 3. persistence proof: a THIRD fetch must still carry the poison
			if !mc.CanRequest(ctx) {
				return nil
			}
			third, err := mc.FetchScoped(ctx, busted)
			if err != nil || !strings.Contains(third.Body, needle) {
				brain.Reason(mc, "belief", fmt.Sprintf("cache_poisoning: %s %s - reflection seen once but not on the third fetch; origin churn, not a cache", busted, h.header))
				continue
			}
			brain.Reason(mc, "conclusion", fmt.Sprintf("cache_poisoning: %s - %s unkeyed header poisoned the cached body (canary present on clean re-fetch AND third fetch)", busted, h.header))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Web cache poisoning via unkeyed header (%s)", h.header),
				Severity: core.SevHigh,
				Asset:    busted, URL: busted, Kind: "cache-poisoning:" + h.kind,
				Description: fmt.Sprintf("The %s header is not part of the cache key: a request carrying it (%s) produced a cached response that still contains the attacker-controlled value on TWO subsequent clean fetches. Every user requesting this URL receives the poisoned body - injected links/redirects pointing at attacker infrastructure, or script-source steering.", h.header, val),
				Remediation:  "Include forwarded headers in the cache key (Vary) or reject requests carrying unexpected forwarded headers; never reflect unkeyed input into cached bodies.",
				Prior:        0.8, Deterministic: true,
				Baseline: &core.Probe{Status: poison.Status, Body: ""},
				Payload: &core.Probe{Status: clean.Status, Headers: clean.Headers, Body: clean.Body},
				Resend: func(rctx context.Context) (*core.Probe, error) {
					return mc.FetchScoped(rctx, busted)
				},
				Reasoning: []string{
					"hypothesis: " + h.header + " is unkeyed and reflected into the cached body",
					"observation: canary " + val + " present on clean re-fetch AND third fetch of " + busted,
					"conclusion: cache poisoning confirmed (three-fetch proof)",
				},
			}); err != nil {
				return err
			}
			return nil // one confirmed poison is the finding
		}
	}
	mc.Logf("cache_poisoning: no unkeyed-header poisoning confirmed across %d target(s)", len(targets))
	return nil
}
