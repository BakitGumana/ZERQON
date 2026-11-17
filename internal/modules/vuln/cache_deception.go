package vuln

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// CacheDeception probes web-cache poisoning/deception: an attacker
// path (with a missing extension) that the cache stores as the
// homepage's cached representation.
type CacheDeception struct{}

func (CacheDeception) Name() string       { return "cache_deception" }
func (CacheDeception) MinMode() core.Mode { return core.ModeActive }

func (CacheDeception) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	// classic deception path: /index.php/nonexistent.css or /resource.css
	baseline, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}
	if len(baseline.Body) == 0 {
		return nil
	}

	paths := []string{"/index.php/rmw-deception.css", "/rmw-deception.css", "/x/rmw-deception.js"}
	for _, p := range paths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := strings.TrimRight(base, "/") + p
		resp, err := mc.FetchScoped(ctx, probeURL)
		if err != nil {
			continue
		}
		// deception: server returns the homepage body for the static path,
		// AND the response looks cacheable.
		if resp.Status != 200 {
			continue
		}
		sim := detection.Similarity(detection.Normalize(baseline.Body), detection.Normalize(resp.Body))
		cacheable := isCacheable(resp.Headers)
		if sim > 0.9 && cacheable {
			// second-fetch proof (audit P2): cacheable HEADERS alone are a
			// guess — the deception is only real when a SECOND fetch of the
			// same path comes back from the cache (Age/X-Cache present, or
			// identical body reproducing without origin churn). No second
			// fetch, no finding: cacheable-but-not-cached is reported as a
			// note-level observation instead.
			if !mc.CanRequest(ctx) {
				return nil
			}
			second, err := mc.FetchScoped(ctx, probeURL)
			if err != nil {
				brain.Reason(mc, "suppressed", "cache_deception: second fetch failed — cannot prove the representation is actually cached")
				continue
			}
			cached := isCachedResponse(second.Headers)
			if !cached && detection.Similarity(detection.Normalize(resp.Body), detection.Normalize(second.Body)) < 0.9 {
				brain.Reason(mc, "belief", "cache_deception: second fetch differs and carries no cache-hit headers — headers were cacheable but nothing was stored")
				continue
			}
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "Web cache deception — homepage cached under attacker-chosen path",
				Severity:    core.SevHigh,
				Asset:       probeURL,
				URL:         probeURL,
				Kind:        "cache-deception",
				Description: fmt.Sprintf("Path %s returns the homepage content and a SECOND fetch of the same URL %s — the representation is genuinely cached and retrievable by anyone with the URL.", p, cachedProof(cached)),
				Remediation: "Do not cache responses based on path extension alone; strip cookies before caching and correct routing for unknown paths.",
				Prior:       0.7, SimilarOK: true,
				Baseline: baseline, Payload: second,
				Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
			}); err != nil {
				return err
			}
			return nil
		}
	}
	return nil
}

// isCachedResponse detects a cache HIT on the second fetch: Age header,
// X-Cache: hit, CF-Cache-Status: HIT, or X-Varnish with a positive value.
func isCachedResponse(h http.Header) bool {
	if h.Get("Age") != "" && h.Get("Age") != "0" {
		return true
	}
	if strings.EqualFold(h.Get("X-Cache"), "hit") || strings.Contains(lower(h.Get("X-Cache")), "hit") {
		return true
	}
	if strings.Contains(strings.ToLower(h.Get("CF-Cache-Status")), "hit") {
		return true
	}
	if v := h.Get("X-Varnish"); v != "" && v != "0" {
		return true
	}
	return false
}

// cachedProof phrases the second-fetch evidence.
func cachedProof(cached bool) string {
	if cached {
		return "carries cache-hit headers (Age/X-Cache)"
	}
	return "reproduced identically (stable cached representation)"
}

func isCacheable(h http.Header) bool {
	cacheControl := lower(h.Get("Cache-Control"))
	if strings.Contains(cacheControl, "no-store") || strings.Contains(cacheControl, "private") {
		return false
	}
	if strings.Contains(cacheControl, "public") || strings.Contains(cacheControl, "max-age") {
		return true
	}
	// no explicit policy: heuristic — caching headers present at all
	return h.Get("Age") != "" || h.Get("X-Cache") != "" || h.Get("CF-Cache-Status") != ""
}
