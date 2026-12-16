package agent

import "strings"

// The data-layer recovery playbook (pinned methodology for extraction
// objectives): classify the target, walk the ladder in order, discriminate
// errors instead of collapsing them, prove one record before bulk, and stop
// rather than spin. Distilled from a proven manual procedure; it is prompt
// text, not code - the tools and gates still own every request.
//
// Generality contract (same rule as the corpus): the universal ladder names
// platform CONVENTIONS as rung-5 examples (WordPress, Shopify - from the
// general procedure) but never a specific TARGET. Platform modules are data:
// each carries its own activation markers, and a module that does not match
// the target is ignored by the model - the ladder stands alone.

// dataLadderPlaybook is the universal procedure for ANY target. It contains
// no target-specific literals: only generic web syntax and platform
// convention examples from the general procedure's rung 5.
const dataLadderPlaybook = `DATA-LAYER RECOVERY PLAYBOOK (use whenever the objective is to find endpoints or extract data):
0. CLASSIFY before requesting: static HTML | SPA (JS-rendered shell) | documented or hidden JSON API | known platform | archive. Branch - never mix one branch's method into another.
1. THE LADDER, in order - stop at the first rung that yields data:
   1. static HTML: records may be in the markup.
   2. embedded state: __NEXT_DATA__, __NUXT__, __INITIAL_STATE__, window.__APOLLO_STATE__, application/ld+json, any large JSON blob in a <script> - often the whole dataset, zero extra requests.
   3. declared feeds: /sitemap.xml /sitemap_index.xml /robots.txt /feed /rss /atom.xml /.well-known/ - a URL inventory even when nothing else yields.
   4. the network layer: read JS bundles for route strings, fetch/axios calls, /api/ and /graphql paths, param names. Route names live in the bundle, not the rendered page.
   5. platform conventions: if Phase 0 identified a known platform, apply its convention module below; otherwise skip to rung 6.
   6. GraphQL: introspect first with POST {"query":"{__schema{types{name}}}"} and read the type list - never hand-write a query from guesses.
   7. rendered DOM: last resort (costs the most, breaks the most).
2. ERROR DISCRIMINATION - these mean different things; never collapse them:
   - 401/403 or "authentication required": a GATED route, or a leaked bad header. Strip headers, retry once; still gated = log it and MOVE ON. Never conclude the API is closed.
   - "not found" / "unknown entity" / "invalid field": WRONG NAME, not auth. Guess another from the bundle vocabulary.
   - 404 with an HTML body: wrong route SHAPE - the server says no such path.
   - 200 with an empty array/object: valid route, wrong filter, or genuinely no rows - vary the filter.
   - 200 with the SPA shell HTML: soft 404; the route does not exist.
   - 429: slow down, honor the retry hint. 500 with an unencoded filter: URL-encode it and retry.
3. TRANSPORT: bare GET, no auth header, no cookies, no api_key until a rung proves it needs one - an absent header is often treated as public, and a present-but-invalid one usually FAILS instead of falling through. One header only if needed: a truthful User-Agent. Ask for the representation you want (Accept: application/json). Stay on the origin that answers; note which host answers what.
4. PROVE ONE RECORD first (?limit=1 or a single item by id): confirm the field names and types are real before any bulk pull. Learn the pagination convention by inspection (limit/offset, page/size, cursor/after, Link header). A count that is EXACTLY a round number (100/500/1000) is a CAP: paginate past it or filter server-side - never trust one dump as complete.
5. AUTH only when a rung proves it: the cheapest credential that rung accepts (a key in the page source, a session from one manual login), applied to the gated routes ONLY.
6. STOP and report instead of looping: 8 consecutive name guesses miss, the same error 3 times, or two consecutive phases produce nothing new. Name the blocker and what was proven.
7. REPORT: the route map (url, method, auth open/gated, shape, record count, fields), the misses with their EXACT error strings (so the discrimination is auditable), and confidence per table: proven / partial / inferred.`

// platformModule is one known platform's convention module: data, not code.
// The module text carries its own activation markers - a module whose
// markers are absent from the target is ignored, and the ladder stands
// alone. Adding a platform = adding an entry here.
type platformModule struct {
	Name    string
	Markers []string // signals the target runs this platform
	Text    string
}

// platformModules is the extensible convention table (Phase 0, branch d).
var platformModules = []platformModule{
	{
		Name:    "app-builder platforms (a SPA on a platform subdomain whose data API is /api/apps/{app_id}/entities/{Entity})",
		Markers: []string{"/api/apps/", "entities."},
		Text: `- APP_ID: a 24-char lowercase hex id in the inline scripts (appId), /api/app-logs/, /api/apps/, or absolute media URLs (/images/public/{APP_ID}/...). NEVER the example id from the API spec.
- ENUMERATE entities: there is no list route. Guess PascalCase singular nouns against GET /api/apps/{APP_ID}/entities/{Guess}, seeded from the bundle (entities.<Name>, <Name>.list()) and the domain. A JSON array/object = the name is real - keep it. "Entity schema {Name} not found in app" = wrong name - next guess. Singular before plural, compound before split, never retry a miss.
- SCHEMA: read the field names off one real record; *_id fields are foreign keys - the referenced collection is the next candidate.
- LIST params: ?limit=N, ?sort=-field, and ?q={"field":"value"} which MUST be URL-encoded (a 500 usually means you forgot). A count of exactly 1000 is a cap: filter per foreign key and concatenate instead of one dump.
- A gated table: the platform's access token lives in localStorage after one manual login - ask the operator for it and apply Authorization: Bearer to THAT route only.`,
	},
}

// ExtractionPlaybook renders the pinned methodology: the universal ladder
// plus every platform convention module. Each module names its own
// activation markers and instructs the model to apply it ONLY when the
// target shows them - a module that does not match is ignored, and the
// ladder stands alone. Both extraction tiers (chat, exploiter) carry it in
// their system prompts.
func ExtractionPlaybook() string {
	pb := dataLadderPlaybook
	for _, m := range platformModules {
		pb += "\n\nMODULE - " + m.Name + " (applies ONLY when the target shows these markers: " +
			strings.Join(m.Markers, ", ") + "; otherwise ignore this module and continue with the ladder):\n" + m.Text
	}
	return pb
}
