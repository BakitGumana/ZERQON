package scraper

// Generated routes (v3 C7): the dictionary pass leads with the DETECTED
// stack and the robots blocklist, but the richest source of likely paths
// is the target itself — SPA router declarations in its markup and inline
// scripts. `path: '/users/:id'` becomes /users/1: params sampled, fed to
// the dictionary pass as generated candidates.

import (
	"regexp"
	"strconv"
)

// spaRouteRe matches SPA router declarations in markup/inline scripts:
// path: '/users/:id' · route: "/admin/settings" · path:'/x'. Lazy and
// bounded at scan time (maxRouterPaths per run).
var spaRouteRe = regexp.MustCompile(`(?i)(?:\bpath|\broute)\s*:\s*['"](/[a-z0-9_\-/:.]*)['"]`)

// routeParamRe matches a router parameter placeholder: :id, :slug.
var routeParamRe = regexp.MustCompile(`:[a-zA-Z_]+`)

// mineRoutes pulls SPA router paths out of one page's body into the run's
// generated set (deduped, capped). Called during the crawl; the
// dictionary pass consumes them as extras.
func (r *Run) mineRoutes(body string) {
	for _, m := range spaRouteRe.FindAllStringSubmatch(body, 50) {
		p := m[1]
		if p == "" || p == "/" {
			continue
		}
		p = sampleRouteParams(p)
		r.mu.Lock()
		if len(r.router) < maxRouterPaths && !r.router[p] {
			r.router[p] = true
		}
		fresh := len(r.router)
		r.mu.Unlock()
		if fresh >= maxRouterPaths {
			return
		}
	}
}

// snapshot returns the mined routes in sorted order (deterministic probes).
func (r *Run) snapshotRoutes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.router))
	for p := range r.router {
		out = append(out, p)
	}
	// insertion order is lost in the map; sort for determinism
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// sampleRouteParams replaces every :param placeholder with a sample value.
// /users/:id → /users/1; /a/:x/b/:y → /a/1/b/1.
func sampleRouteParams(p string) string {
	return routeParamRe.ReplaceAllStringFunc(p, func(string) string {
		return strconv.Itoa(1)
	})
}
