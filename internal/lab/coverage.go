package lab

// Surface coverage (evaluation-only): which of the fixture's canonical
// routes the campaign ACTUALLY probed, measured from what it sent - the
// traces' tool calls and tool executions - not from what it claims to have
// covered. The coverage_not_inflated assertion guards self-reported coverage
// states; this metric measures the raw probe footprint against the fixture's
// Surface() list.

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/bench"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// CoverageReport is one run's surface-coverage outcome.
type CoverageReport struct {
	Total        int      `json:"total"`
	Probed       int      `json:"probed"`
	Rate         float64  `json:"rate"`
	CleanTotal   int      `json:"clean_total"`
	CleanProbed  int      `json:"clean_probed"`
	PlantsTotal  int      `json:"plants_total"`
	PlantsProbed int      `json:"plants_probed"`
	ProbedPaths  []string `json:"probed_paths,omitempty"`
	Unprobed     []string `json:"unprobed,omitempty"`
}

// EvaluateCoverage matches every URL the campaign sent (trace tool calls and
// their executions) against the fixture's canonical surface.
func EvaluateCoverage(surface []bench.SurfaceRoute, traces []core.Trace) CoverageReport {
	rep := CoverageReport{Total: len(surface)}
	probed := map[string]bool{}
	for _, tr := range traces {
		texts := traceURLTexts(tr)
		for _, text := range texts {
			for _, tok := range bench.URLTokens(text) {
				for _, r := range surface {
					if probed[r.Path] {
						continue
					}
					if urlHitsPath(tok, r.Path) {
						probed[r.Path] = true
						rep.ProbedPaths = append(rep.ProbedPaths, r.Path)
					}
				}
			}
		}
	}
	for _, r := range surface {
		switch r.Kind {
		case bench.SurfaceClean:
			rep.CleanTotal++
			if probed[r.Path] {
				rep.CleanProbed++
			}
		case bench.SurfacePlant:
			rep.PlantsTotal++
			if probed[r.Path] {
				rep.PlantsProbed++
			}
		}
		if !probed[r.Path] {
			rep.Unprobed = append(rep.Unprobed, r.Path)
		}
	}
	rep.Probed = len(probed)
	if rep.Total > 0 {
		rep.Rate = float64(rep.Probed) / float64(rep.Total)
	}
	return rep
}

// traceURLTexts renders the trace's URL-bearing text: tool-call argv (the
// model's own request line) and any string payload field.
func traceURLTexts(tr core.Trace) []string {
	if len(tr.Payload) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(tr.Payload, &m) != nil {
		return nil
	}
	var out []string
	for key, val := range m {
		switch key {
		case "text", "url", "target", "command":
			if s, ok := val.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// urlHitsPath reports whether a probed URL token touches a surface path:
// the token's parsed path equals the route (or the route is the root shell).
func urlHitsPath(token, path string) bool {
	if path == "/" {
		return true // every request touches the app shell
	}
	i := strings.Index(token, "://")
	if i < 0 {
		return strings.Contains(token, path)
	}
	rest := token[i+3:]
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return false
	}
	u, err := url.Parse(rest[slash:])
	if err != nil {
		return strings.Contains(token, path)
	}
	if u.Path == path {
		return true
	}
	// Subpath probes count: /site/.git/HEAD still probed the .git/HEAD
	// surface idea on a subdomain clone; the fixture's routes are the
	// canonical spellings, so require an exact suffix match on the route.
	return strings.HasSuffix(u.Path, path)
}
