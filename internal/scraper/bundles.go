package scraper

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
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

// secretPatterns: high-confidence credential shapes in JS bundles. The set
// is the superset of the recon secrets module (classic + fine-grained
// GitHub, legacy + project-scoped OpenAI, publishable Stripe, PEM private
// keys, generic api_key/password assignments) so a key planted in a client
// config cannot be invisible to the scrape chain.
var secretPatterns = []struct {
	re   *regexp.Regexp
	note string
	sev  core.Severity
}{
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key id", core.SevCritical},
	{regexp.MustCompile(`sk_live_[0-9a-zA-Z]{16,}`), "Stripe live secret key", core.SevCritical},
	{regexp.MustCompile(`pk_live_[0-9a-zA-Z]{16,}`), "Stripe publishable key", core.SevInfo},
	{regexp.MustCompile(`ghp_[0-9A-Za-z]{30,}`), "GitHub personal access token", core.SevCritical},
	{regexp.MustCompile(`github_pat_[0-9A-Za-z_]{22,}`), "GitHub fine-grained token", core.SevCritical},
	{regexp.MustCompile(`AIza[0-9A-Za-z\-_]{30,}`), "Google API key", core.SevHigh},
	{regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,}`), "Slack token", core.SevHigh},
	{regexp.MustCompile(`sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}`), "OpenAI API key", core.SevHigh},
	{regexp.MustCompile(`sk-(?:proj|live)-[A-Za-z0-9_\-]{20,}`), "OpenAI project key", core.SevHigh},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`), "JWT token", core.SevMedium},
	{regexp.MustCompile(`(?i)api[_-]?key\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`), "Generic API key", core.SevMedium},
	{regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*["'][^"'\s]{8,}["']`), "Embedded password", core.SevHigh},
	{regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`), "PEM private key", core.SevCritical},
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
	// collection idioms across BaaS SDKs — the name matters, not the
	// library: supabase/firebase .from("students"), firestore
	// .collection("students"), and the path-shaped platforms.
	{regexp.MustCompile("\\bfrom\\(\\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]"), "entity"},
	{regexp.MustCompile("\\bcollection\\(\\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]"), "entity"},
	{regexp.MustCompile(`/(?:rest/v1|items|collections)/([A-Za-z_][A-Za-z0-9_-]*)`), "entity"},
	{regexp.MustCompile(`/wp-json/wp/v2/([A-Za-z_][A-Za-z0-9_-]*)`), "entity"},
	// dynamic imports + chunk names → sibling bundle discovery
	{regexp.MustCompile("import\\(\\s*[\"'`]([^\"'`]+\\.js)[\"'`]\\)"), "chunk"},
	{regexp.MustCompile("[\"'`](chunk-[A-Za-z0-9]+\\.js)[\"'`]"), "chunk"},
	// absolute origins — recorded, never fetched when foreign
	// (the group matters: the harvest loop reads capture group 1)
	{regexp.MustCompile(`(https?://[A-Za-z0-9.\-_]+(?::[0-9]+)?)`), "origin"},
}

// appIDRe finds BaaS application ids embedded in harvested API paths
// (e.g. /api/apps/000000000000000000000000/entities/... or /apps/{id}/...).
var appIDRe = regexp.MustCompile(`/(?:api/)?apps/([0-9a-fA-F]{8,})`)

// hexIDRe is the fallback: base44-style app ids are 20-32 lowercase hex
// characters that appear as string constants next to the API client.
var hexIDRe = regexp.MustCompile(`[0-9a-f]{20,32}`)

// appIDCtxRe anchors the id to its config key — far stronger than a bare
// hex scan, which false-positives on float constants like 1.797e+292.
// Case-insensitive on the KEY only (the bundle says appId, the grammar
// says app_id); the id itself stays lowercase-hex.
var appIDCtxRe = regexp.MustCompile(`(?i:app_?id)[^0-9a-z]{0,12}[\x60"']([0-9a-f]{20,32})[\x60"']`)

// templateRe matches one ES template placeholder in a harvested path.
var templateRe = regexp.MustCompile(`\$\{[^}]+\}`)

// stageBundles fetches and mines same-host bundles. Returns the harvested
// API path candidates (Stage C input) and the detected backend fingerprint.
func (r *Run) stageBundles(scriptURLs []string) (candidates []string, fingerprint string) {
	r.setStage("bundles")
	if len(scriptURLs) == 0 {
		return nil, ""
	}

	seen := map[string]bool{}
	// deterministic, app-code-first order: the script list arrives in
	// crawl-discovery order and the cap would otherwise mine a random
	// sample of the site's bundles per run
	queue := core.PrioritizeJS(scriptURLs)
	var origins []string
	var entityNames []string
	var allPaths []string
	seenEntity := map[string]bool{}
	appID := ""
	ctxID := "" // appId:`...` config anchor — wins over every other source
	hexID := "" // last-resort hex constant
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

		probe, err := r.fetchPage(u)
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
		if ctxID == "" {
			// strongest signal first: the id named in the SDK config
			// (appId:`6ab8ec10...`). A bare hex scan runs LAST — it once
			// grabbed a float constant and every entity probe 404'd.
			ctxID = appIDFromContext(string(body))
		}
		if appID == "" {
			for _, p := range paths {
				if m := appIDRe.FindStringSubmatch(p); m != nil {
					appID = m[1]
					break
				}
			}
		}
		if hexID == "" {
			hexID = appIDFromHex(string(body))
		}
		b.Secrets = harvestSecrets(string(body))
		// platform-agnostic client config harvest: app ids, API keys,
		// project URLs and other runtime config ride bundles as literal
		// strings even when the app id never appears as its own literal.
		r.mineConfig(string(body), u, "bundle")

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

	// id priority: config anchor > path-embedded > head intel > bare hex
	// (the comment lied before: hex ran BEFORE head, and on a live target
	// it picked a build hash while the correct id sat in the page head)
	switch {
	case ctxID != "":
		appID = ctxID
	case appID == "" && len(r.headIDsSnapshot()) > 0:
		appID = r.headIDsSnapshot()[0]
	case appID == "" && hexID != "":
		appID = hexID
	}
	if appID == "" {
		for _, h := range r.headIDsSnapshot() {
			appID = h
			break
		}
	}
	r.appID = appID

	fingerprint = detectFingerprint(append(origins, r.configOriginsSnapshot()...), allPaths)
	if fingerprint == "" {
		fingerprint = r.guessFingerprint()
	}
	// candidates: adapter-derived entity paths + RESOLVED templates +
	// concrete path-shaped literals. Raw `${...}` templates are never
	// probed as-is (25 garbage GETs against a live target taught that):
	// the first placeholder is resolved with the discovered app id when
	// one exists, and templates that stay unresolved are dropped.
	derived := deriveFor(fingerprint, appID, entityNames, allPaths, r.headPrefixesSnapshot())
	resolved := resolveTemplates(allPaths, appID)
	concrete := pathShaped(allPaths)
	// router-fallback drop: when the adapter's grammar speaks the API
	// mount, the /apps/{id}/... router shape only produces SOFT_404s
	g := grammarFor(fingerprint)
	if g != nil && g.pathShape != "" && hasAPIShape(derived) {
		resolved = dropPrefix(resolved, g.pathShape)
		concrete = dropPrefix(concrete, g.pathShape)
	}
	candidates = append(append(derived, resolved...), concrete...)
	return candidates, fingerprint
}

// headPrefixesMountAPI reports whether a page-head prefix proves the API
// lives under /api/ (e.g. the /api/app-logs/{appId}/... analytics beacon).
func headPrefixesMountAPI(prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(p, "/api/") {
			return true
		}
	}
	return false
}

// harvestLiterals extracts URL-shaped strings with context windows.
// Returns the bundle's literals, any entity names, foreign origins, and
// the API-shaped paths (Stage C candidates from this bundle).
func harvestLiterals(bundleURL, body string, literals []Ctx, seenEntity map[string]bool, entityNames, origins []string) ([]Ctx, []string, []string, []string) {
	var paths []string
	for _, lr := range literalRes {
		for _, loc := range lr.re.FindAllStringSubmatchIndex(body, 300) {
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
	case strings.Contains(joined, "/apps/") && strings.Contains(joined, "/entities/"):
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
func deriveAPIPaths(fingerprint string, entityNames []string, appID string, paths []string, headPrefixes []string) []string {
	switch fingerprint {
	case "base44":
		if appID == "" {
			return nil
		}
		// the backend mounts under /api/apps/ (the methodology's curl
		// shape); /apps/{id}/... without it is the SPA router fallback.
		// Some deployments differ, so /apps/ remains the fallback when no
		// /api/apps/ literal was harvested AND no head prefix proves the
		// /api/ mount.
		prefix := "/api/apps/"
		if !containsAPIShape(paths) && !headPrefixesMountAPI(headPrefixes) {
			prefix = "/apps/"
		}
		var out []string
		for _, e := range entityNames {
			out = append(out, prefix+appID+"/entities/"+e+"?limit=1")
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

// pathShaped keeps only concrete path-shaped literals for the Stage C walk
// (relative URLs starting with "/"); raw ES templates (${...}) and foreign
// origins never become candidates — probing "/apps/${t}/x" verbatim is a
// guaranteed-garbage GET.
func pathShaped(vals []string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && !strings.Contains(v, "${") {
			out = append(out, v)
		}
	}
	return out
}

// containsAPIShape reports whether any harvested path already speaks the
// /api/apps/ mount.
func containsAPIShape(paths []string) bool {
	for _, p := range paths {
		if strings.Contains(p, "/api/apps/") {
			return true
		}
	}
	return false
}

// hasAPIShape is containsAPIShape over derived candidates.
func hasAPIShape(candidates []string) bool {
	for _, c := range candidates {
		if strings.HasPrefix(c, "/api/apps/") {
			return true
		}
	}
	return false
}

// dropPrefix removes paths starting with mount (the router-fallback drop).
func dropPrefix(vals []string, mount string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if !strings.HasPrefix(v, mount) {
			out = append(out, v)
		}
	}
	return out
}

// appIDFromContext extracts the BaaS app id from its config key
// (appId:`6ab8ec10...`) — the strongest signal.
func appIDFromContext(body string) string {
	if m := appIDCtxRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// appIDFromHex is the last-resort scan: a bare hex constant, requiring at
// least three distinct a-f letters so float literals
// (1.7976931348623157e+292) fail the match.
func appIDFromHex(body string) string {
	for _, m := range hexIDRe.FindAllString(body, 20) {
		letters := map[rune]bool{}
		for _, r := range m {
			if r >= 'a' && r <= 'f' {
				letters[r] = true
			}
		}
		if len(letters) >= 3 {
			return m
		}
	}
	return ""
}

// resolveTemplates resolves ES template literals against the discovered
// app id: the FIRST placeholder is the app id in the base44 grammar
// (/apps/${t}/entities/...). Templates that still contain placeholders
// after that (route-specific ids) are dropped — one bounded guess, not a
// blind walk. Requires the methodology's premise: the app id rides as a
// constant in the bundle.
func resolveTemplates(vals []string, appID string) []string {
	if appID == "" {
		return nil
	}
	out := make([]string, 0, len(vals))
	seen := map[string]bool{}
	for _, v := range vals {
		if !strings.HasPrefix(v, "/") || !strings.Contains(v, "${") {
			continue
		}
		i := strings.Index(v, "${")
		j := strings.Index(v[i:], "}")
		if j < 0 {
			continue
		}
		r := v[:i] + appID + v[i+j+1:]
		if strings.Contains(r, "${") || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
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
