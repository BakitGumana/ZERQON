package vuln

import (
	"context"
	"fmt"
	"net/http"
	"strings"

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
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "Web cache deception — homepage cached under attacker-chosen path",
				Severity:    core.SevHigh,
				Asset:       probeURL,
				URL:         probeURL,
				Kind:        "cache-deception",
				Description: fmt.Sprintf("Path %s returns the homepage content with cacheable headers, so a cache may store the page (with any Set-Cookie) under a URL an attacker can request.", p),
				Remediation: "Do not cache responses based on path extension alone; strip cookies before caching and correct routing for unknown paths.",
				Prior:       0.7, SimilarOK: true,
				Baseline: baseline, Payload: resp,
				Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
			}); err != nil {
				return err
			}
			return nil
		}
	}
	return nil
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
