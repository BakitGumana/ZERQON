package scraper

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// Bundle is one mined JavaScript file: identity (URL + sha256 for
// staleness detection), what it leaked (URL literals, entity names, route
// strings, secrets — each with a context window), and whether a source map
// shipped next to it.
type Bundle struct {
	URL            string `json:"url"`
	SHA256         string `json:"sha256"`
	Status         int    `json:"status"`
	Size           int    `json:"size"`
	SourcemapFound bool   `json:"sourcemap_found"`
	SourcemapHint  string `json:"sourcemap_hint,omitempty"`
	Literals       []Ctx  `json:"literals,omitempty"`
	Secrets        []Ctx  `json:"secrets,omitempty"`
}

// secretPatterns: high-confidence credential shapes in JS bundles
// (same shapes as the recon js_analysis module — kept local so the
// packages stay decoupled).
var secretPatterns = []struct {
	re   *regexp.Regexp
	note string
}{
	{regexp.MustCompile(`AIza[0-9A-Za-z\-_]{30,}`), "Google API key"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key id"},
	{regexp.MustCompile(`sk_live_[0-9a-zA-Z]{16,}`), "Stripe live secret key"},
	{regexp.MustCompile(`ghp_[0-9A-Za-z]{30,}`), "GitHub personal access token"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}`), "JWT token"},
	{regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,}`), "Slack token"},
}

// literalRes pull API-ish strings out of (minified) bundles: explicit call
// sites first, then generic path-shaped literals. Minification renames
// identifiers but preserves string literals — that is the seam.
var literalRes = []struct {
	re   *regexp.Regexp
	kind string
}{
	// fetch(...)/axios.get(...)/.open(...) call sites — highest signal
	{regexp.MustCompile("(?:fetch|axios(?:\\.[a-z]+)?|\\.(?:open|get|post|put|delete|patch))\\(\\s*[\"'`]([^\"'`]{3,150})"), "callsite"},
	// API-shaped path literals
	{regexp.MustCompile("[\"'`]((?:/(?:api|v[0-9]+|rest|graphql|service|internal|admin)(?:/[A-Za-z0-9_\\-./{}$]){1,80}))[\"'`]"), "path"},
	// framework routes: path:"/faculty", pathname:"..."
	// (interpreted strings: a backtick inside the regex needs no escaping,
	// matching the js_analysis style)
	{regexp.MustCompile("\\bpath(?:name)?\\s*:\\s*[\"'`](/[^\"'`]+)"), "route"},
	// entity registries: Be.entities.Student, entities.Student.list(
	{regexp.MustCompile(`entities\.([A-Z][A-Za-z0-9_]+)`), "entity"},
	// dynamic imports + chunk names → sibling bundle discovery
	{regexp.MustCompile("import\\(\\s*[\"'`]([^\"'`]+\\.js)[\"'`]\\)"), "chunk"},
	{regexp.MustCompile("[\"'`](chunk-[A-Za-z0-9]+\\.js)[\"'`]"), "chunk"},
	// absolute origins — recorded, never fetched when foreign
	// (the group matters: the harvest loop reads capture group 1)
	{regexp.MustCompile(`(https?://[A-Za-z0-9.\-_]+(?::[0-9]+)?)`), "origin"},
}

// appIDRe finds BaaS application ids embedded in harvested API paths
// (e.g. /api/apps/000000000000000000000000/entities/...).
var appIDRe = regexp.MustCompile(`/api/apps/([0-9a-fA-F]{8,})`)

// stageBundles fetches and mines same-host bundles. Returns the harvested
// API path candidates (Stage C input) and the detected backend fingerprint.
func (r *Run) stageBundles(scriptURLs []string) (candidates []string, fingerprint string) {
	r.setStage("bundles")
	if len(scriptURLs) == 0 {
		return nil, ""
	}

	seen := map[string]bool{}
	queue := append([]string{}, scriptURLs...)
	var origins []string
	var entityNames []string
	var allPaths []string
	seenEntity := map[string]bool{}
	appID := ""
	bundlesDone := 0
	mapProbes := 0

	for len(queue) > 0 && bundlesDone < maxBundles {
		if r.ctx.Err() != nil {
			return candidates, fingerprint
		}
		u := queue[0]
		queue = queue[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		r.setCurrent(u)

		probe, err := r.client.Get(r.ctx, u, r.baseHeaders())
		if err != nil || probe.Status >= 400 {
			continue
		}
		bundlesDone++
		body := []byte(probe.Body)
		if len(body) > maxBundleBytes {
			body = body[:maxBundleBytes]
		}
		r.addBytes(int64(len(body)))

		b := Bundle{URL: u, SHA256: sha256s(body), Status: probe.Status, Size: len(body)}
		var paths []string
		b.Literals, entityNames, origins, paths = harvestLiterals(u, string(body), b.Literals, seenEntity, entityNames, origins)
		allPaths = append(allPaths, paths...)
		if appID == "" {
			for _, p := range paths {
				if m := appIDRe.FindStringSubmatch(p); m != nil {
					appID = m[1]
					break
				}
			}
		}
		b.Secrets = harvestSecrets(string(body))

		// source map: one GET per bundle, capped — a 200 with a JSON body
		// means original source shipped (the methodology's "whole job in
		// one file"); record the hint, never store the whole map.
		if mapProbes < maxMapProbes {
			mapProbes++
			if mp, merr := r.client.Get(r.ctx, u+".map", r.baseHeaders()); merr == nil && mp.Status == 200 &&
				strings.HasPrefix(strings.TrimSpace(mp.Body), "{") {
				b.SourcemapFound = true
				b.SourcemapHint = truncate(strings.TrimSpace(mp.Body), 200)
			}
		}

		// sibling chunks discovered inside this bundle re-enter the queue
		// (relative names resolve against the bundle's own URL)
		for _, l := range b.Literals {
			if l.Kind != "chunk" {
				continue
			}
			if cu := sameHostURL(mustURL(u), l.Value); cu != nil && !seen[cu.String()] {
				queue = append(queue, cu.String())
			}
		}

		r.mu.Lock()
		r.stat.BundlesDone = bundlesDone
		r.mu.Unlock()
		_ = r.store.SaveScrapeItem(r.id, "bundle", u, mustJSON(b))
	}

	fingerprint = detectFingerprint(origins, allPaths)
	// candidates: fingerprint-derived paths PLUS every harvested path-shaped
	// literal (fetch/axios call sites, /api/... strings). The first build of
	// this returned only the derived set — a plain REST site (no BaaS
	// grammar) walked nothing.
	candidates = append(deriveAPIPaths(fingerprint, entityNames, appID), pathShaped(allPaths)...)
	return candidates, fingerprint
}

// harvestLiterals extracts URL-shaped strings with context windows.
// Returns the bundle's literals, any entity names, foreign origins, and
// the API-shaped paths (Stage C candidates from this bundle).
func harvestLiterals(bundleURL, body string, literals []Ctx, seenEntity map[string]bool, entityNames, origins []string) ([]Ctx, []string, []string, []string) {
	var paths []string
	for _, lr := range literalRes {
		for _, loc := range lr.re.FindAllStringSubmatchIndex(body, 60) {
			if len(loc) < 4 {
				continue
			}
			val := body[loc[2]:loc[3]]
			if val == "" || len(val) > 200 {
				continue
			}
			lit := Ctx{Value: val, Kind: lr.kind, Context: around(body, val, 200)}

			switch lr.kind {
			case "origin":
				// every origin is recorded; only same-host ones ever
				// become fetch candidates later
				origins = append(origins, val)
				literals = append(literals, lit)
			case "entity":
				name := val
				if !seenEntity[name] {
					seenEntity[name] = true
					entityNames = append(entityNames, name)
				}
				literals = append(literals, lit)
			case "path", "callsite":
				paths = append(paths, val)
				literals = append(literals, lit)
			default:
				literals = append(literals, lit)
			}
		}
	}
	return literals, entityNames, origins, paths
}

// harvestSecrets scans a bundle for credential-shaped literals.
func harvestSecrets(body string) []Ctx {
	var out []Ctx
	seen := map[string]bool{}
	for _, sp := range secretPatterns {
		for _, m := range sp.re.FindAllString(body, 5) {
			if seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, Ctx{Value: m, Kind: sp.note, Context: around(body, m, 200)})
		}
	}
	return out
}

// detectFingerprint names the backend grammar from harvested origins and
// paths — pure string matching, zero requests (methodology Step 4).
func detectFingerprint(origins, paths []string) string {
	for _, o := range origins {
		if strings.Contains(o, "firebaseio.com") || strings.Contains(o, "firebasedatabase.app") {
			return "firebase"
		}
		if strings.Contains(o, "supabase.co") || strings.Contains(o, "supabase.in") {
			return "supabase"
		}
	}
	joined := strings.Join(origins, " ") + " " + strings.Join(paths, " ")
	switch {
	case strings.Contains(joined, "/api/apps/") && strings.Contains(joined, "/entities/"):
		return "base44"
	case strings.Contains(joined, "/rest/v1/"):
		return "supabase"
	case strings.Contains(joined, "/v1/graphql"):
		return "hasura"
	case strings.Contains(joined, "firebaseio.com"):
		return "firebase"
	default:
		return ""
	}
}

// deriveAPIPaths turns the fingerprint grammar + harvested entity names
// into same-host candidate paths for Stage C. Everything stays on the
// target origin; vendor hosts are never contacted. Templates without a
// discoverable app id are dropped rather than probed blind.
func deriveAPIPaths(fingerprint string, entityNames []string, appID string) []string {
	switch fingerprint {
	case "base44":
		if appID == "" {
			return nil
		}
		var out []string
		for _, e := range entityNames {
			out = append(out, "/api/apps/"+appID+"/entities/"+e+"?limit=1")
		}
		return out
	case "supabase":
		var out []string
		for _, e := range entityNames {
			out = append(out, "/rest/v1/"+e+"?select=*")
		}
		return out
	case "hasura":
		return []string{"/v1/graphql"}
	default: // firebase needs the project id; literals already carry real paths
		return nil
	}
}

// pathShaped keeps only path-shaped literals for the Stage C walk
// (relative URLs starting with "/"); foreign origins were recorded but
// never become candidates.
func pathShaped(vals []string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") {
			out = append(out, v)
		}
	}
	return out
}

// mustURL parses s or nil (parsing is always valid for URLs we produced).
func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return nil
	}
	return u
}

// mustJSON marshals or "{}" (persistence must never fail a run).
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
