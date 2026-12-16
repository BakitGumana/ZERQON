package agent

// Session fact corpus + generic endpoint synthesis (F of the chat
// reliability plan). The chat tier's whole value over a plain model is that
// the HARNESS does the mechanical reasoning: harvest typed facts from every
// tool result, combine them into concrete endpoint candidates, and hand the
// model a numbered list it can verify one http call at a time.
//
// Generality contract (design rule, enforced by TestSynthesisIsGeneric):
//   - this file knows URL/JS SYNTAX and id SHAPES, never a target. No
//     platform names, no hardcoded paths, no per-site branches. The only
//     literals are generic web syntax (fetch/axios/XHR) and generic REST
//     vocabulary used for low-priority convention candidates.
//   - every synthesized candidate traces to corpus evidence (a template
//     from the target's own output, a word from its pages, an id from its
//     responses) and carries that derivation in its note line.
//   - candidates are PROPOSALS: the model verifies each with http and
//     reports the real status; nothing here sends anything.

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// urlTemplate is one placeholder-bearing path harvested from page source.
// harvestIdx records which tool output produced it, so slot fills prefer
// facts from the same output before facts from later ones.
type urlTemplate struct {
	Method     string // the template's own method ("" = unknown)
	Raw        string // /api/app-logs/${appId}/log-user-in-app/${pageName}
	Slots      []string
	Source     string // "" = page source, "spec" = OpenAPI path key
	harvestIdx int
}

// wordFact is one resource/entity word plus the harvest that produced it.
type wordFact struct {
	word string
	idx  int
}

// Corpus accumulates typed facts for one chat Run. Methods are
// mutex-guarded because the harvester runs inside the model loop while
// emission reads the note.
type Corpus struct {
	mu        sync.Mutex
	ids       []string // 24-hex first, then UUIDs (observed order)
	pathIDs   []string // id-KEYED values from JSON ("orderId":"8451")
	words     []wordFact
	wordsSeen map[string]bool
	templates []urlTemplate
	urls      []string // real URLs that were actually fetched
	bundles   []string // JS bundle paths seen in page sources
	lastNote  string
	harvCount int
}

func NewCorpus() *Corpus {
	return &Corpus{wordsSeen: map[string]bool{}}
}

var (
	hex24Re = regexpMustCompile(`(?i)\b[0-9a-f]{24}\b`)
	uuidRe  = regexpMustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

	// pathIDRe catches JSON id-keyed values ("orderId":"8451",
	// "user_id": 4242) - the values Round 2 builds detail routes from.
	pathIDStrRe = regexpMustCompile(`"([A-Za-z0-9_]*[iI]d)":\s*"([A-Za-z0-9\-]{1,64})"`)
	pathIDNumRe = regexpMustCompile(`"([A-Za-z0-9_]*[iI]d)":\s*(\d{1,12})\b`)

	// hyphenLiteralRe harvests slug-shaped string literals
	// (window.SHOP = "brew-supply") that slots like ${slug} need.
	hyphenLiteralRe = regexpMustCompile(`["']([a-z][a-z0-9]+(?:-[a-z0-9]+)+)["']`)

	// defaultLiteralRe harvests the JS default-value idiom
	// (getPageNameFromPath(path) || "home"): a slot's own fallback value is
	// the best fill for that slot.
	defaultLiteralRe = regexpMustCompile(`\|\|\s*"([a-z][a-z0-9_\-]{1,30})"`)

	// scriptSrcRe harvests the page's JS bundle paths (rung 4: route names
	// and entity vocabularies live in the bundle, not the rendered page).
	scriptSrcRe = regexpMustCompile(`<script[^>]+src="(/[^"]+\.js)"`)

	// specPathRe harvests OpenAPI path keys
	// ("/api/apps/{app_id}/entities/User"): the REAL route inventory of the
	// target, with {param} placeholders (converted to ${param} slots).
	specPathRe = regexpMustCompile("\"(/[^\"\\n]*\\{[A-Za-z_][A-Za-z0-9_]*\\}[^\"\\n]*)\"\\s*:\\s*\\{")
	specBrace  = regexpMustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

	// fetchTemplateRe captures placeholder-bearing URL strings handed to the
	// common JS request primitives. Syntax of the web, nothing else.
	fetchTemplateRe = regexpMustCompile("(?i)(?:fetch|axios(?:\\.[a-z]+)?|\\$\\.(?:get|post|put|delete|patch)|xmlhttprequest\\.open)\\s*\\(\\s*[\"'`]([^\"'`]*)[\"'`]")

	// backtickTemplateRe harvests placeholder-bearing path literals wherever
	// they appear (minified bundles build URLs into variables before the
	// call, so fetch-adjacency alone misses them). The filter requires a
	// static path segment of 4+ chars so CSS/interpolation noise stays out.
	backtickTemplateRe = regexpMustCompile("`([^`]*)`")

	// Entity/resource words, in the shapes generated API clients and route
	// tables use: entities.Student, Student.list(), "students": [ ... ],
	// path: "/students/:id".
	entityWordRe = regexpMustCompile(`\bentities\.([A-Za-z][A-Za-z0-9_]{1,40})\b`)
	methodWordRe = regexpMustCompile(`\b([A-Z][A-Za-z0-9_]{2,40})\.(?:list|get|create|update|delete|find|save|remove)\s*\(`)
	jsonKeyRe    = regexpMustCompile(`"([a-z][a-z0-9_]{2,24})":\s*[\[{"]`)
	routeWordRe  = regexpMustCompile(`["']\/([a-z0-9][a-z0-9_\-\/:\.\{\}]{1,60})["']`)

	slotRe = regexpMustCompile(`\$\{([A-Za-z0-9_]+)\}`)
)

// harvestCall records a URL that was actually fetched (path anatomy).
func (c *Corpus) harvestCall(url string) {
	if url == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !containsStr(c.urls, url) {
		c.urls = append(c.urls, url)
	}
}

// harvest pulls typed facts out of one tool output. It returns whether
// anything new was learned (so callers can skip re-noting). Every fact is
// stamped with this output's harvest index so slot fills can prefer facts
// from the same output.
func (c *Corpus) harvest(out string) bool {
	if strings.TrimSpace(out) == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := c.harvCount
	c.harvCount++
	newFacts := false

	// A spec document's EXAMPLE values (ids, emails, sample rows) are
	// placeholders - harvesting them would poison the corpus with the exact
	// invented ids the id guard exists to catch. Only the PATHS are real,
	// and they are the target's full route inventory. Data-entity routes
	// rank first; the management/API-plumbing routes are capped out.
	if looksLikeAPISpec(out) {
		var entityPaths, otherPaths []string
		for _, m := range specPathRe.FindAllStringSubmatch(out, -1) {
			raw := specBrace.ReplaceAllString(m[1], "$${$1}")
			if strings.Contains(raw, "/entities/") {
				entityPaths = append(entityPaths, raw)
			} else {
				otherPaths = append(otherPaths, raw)
			}
		}
		added := 0
		for _, raw := range append(entityPaths, otherPaths...) {
			if added >= 12 || c.seenTemplate(raw) {
				continue
			}
			if c.addTemplate(raw, "", idx, "spec") {
				added++
				newFacts = true
			}
		}
		return newFacts
	}

	for _, id := range findAll(hex24Re, out) {
		if !containsStr(c.ids, id) {
			// 24-hex goes first: it is the strongest, most specific shape.
			c.ids = append([]string{id}, c.ids...)
			newFacts = true
		}
	}
	for _, id := range findAll(uuidRe, out) {
		if !containsStr(c.ids, id) {
			c.ids = append(c.ids, id)
			newFacts = true
		}
	}
	for _, m := range pathIDStrRe.FindAllStringSubmatch(out, -1) {
		if !containsStr(c.pathIDs, m[2]) && !hex24Re.MatchString(m[2]) && !uuidRe.MatchString(m[2]) {
			c.pathIDs = append(c.pathIDs, m[2])
			newFacts = true
		}
	}
	for _, m := range pathIDNumRe.FindAllStringSubmatch(out, -1) {
		if !containsStr(c.pathIDs, m[2]) {
			c.pathIDs = append(c.pathIDs, m[2])
			newFacts = true
		}
	}
	for _, m := range fetchTemplateRe.FindAllStringSubmatch(out, -1) {
		if c.addTemplate(m[1], templateMethod(out, m[1]), idx) {
			newFacts = true
		}
	}
	// Minified bundles build URLs into variables first ("const i =
	// `/apps/${t}/entities/${n}`"), so fetch-adjacency is not enough: every
	// backtick literal that shapes a path is a template candidate.
	for _, m := range backtickTemplateRe.FindAllStringSubmatch(out, -1) {
		if c.addTemplate(normalizeTemplate(m[1]), "", idx) {
			newFacts = true
		}
	}
	for _, w := range harvestWords(out) {
		if !c.wordsSeen[strings.ToLower(w)] {
			c.wordsSeen[strings.ToLower(w)] = true
			c.words = append(c.words, wordFact{word: w, idx: idx})
			newFacts = true
		}
	}
	for _, m := range hyphenLiteralRe.FindAllStringSubmatch(out, -1) {
		if !c.wordsSeen[m[1]] && !stopWords[m[1]] {
			c.wordsSeen[m[1]] = true
			c.words = append(c.words, wordFact{word: m[1], idx: idx})
			newFacts = true
		}
	}
	for _, m := range defaultLiteralRe.FindAllStringSubmatch(out, -1) {
		if !c.wordsSeen[m[1]] && !stopWords[m[1]] {
			c.wordsSeen[m[1]] = true
			c.words = append(c.words, wordFact{word: m[1], idx: idx})
			newFacts = true
		}
	}
	for _, m := range scriptSrcRe.FindAllStringSubmatch(out, -1) {
		if !containsStr(c.bundles, m[1]) {
			c.bundles = append(c.bundles, m[1])
			newFacts = true
		}
	}
	return newFacts
}

// unfetchedBundles returns the JS bundles seen in page sources that no tool
// has fetched yet (rung 4: the route and entity vocabulary lives there).
func (c *Corpus) unfetchedBundles() []string {
	var out []string
	for _, b := range c.bundles {
		fetched := false
		for _, u := range c.urls {
			if strings.HasSuffix(u, b) {
				fetched = true
				break
			}
		}
		if !fetched {
			out = append(out, b)
		}
	}
	return out
}

func (c *Corpus) seenTemplate(raw string) bool {
	for _, t := range c.templates {
		if t.Raw == raw {
			return true
		}
	}
	return false
}

// addTemplate validates and stores one harvested path template. A template
// must carry at least one placeholder and one static path segment of 4+
// characters (CSS/interpolation noise has neither). A leading ${...}
// base-URL variable is stripped; the remainder starts at its first "/".
func (c *Corpus) addTemplate(raw, method string, idx int, source ...string) bool {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "${") || !strings.Contains(raw, "/") {
		return false
	}
	// Strip a leading base-URL variable ("${t}/api/apps/..." -> "/api/...").
	if strings.HasPrefix(raw, "${") {
		if end := strings.Index(raw, "}"); end >= 0 {
			raw = raw[end+1:]
		}
	}
	if !strings.HasPrefix(raw, "/") {
		return false
	}
	segs := strings.Split(strings.Trim(raw, "/"), "/")
	static := 0
	for _, s := range segs {
		if !strings.Contains(s, "${") && len(strings.Trim(s, "-")) >= 4 {
			static++
		}
	}
	if static == 0 {
		return false
	}
	if c.seenTemplate(raw) {
		return false
	}
	slots := []string{}
	for _, s := range slotRe.FindAllStringSubmatch(raw, -1) {
		slots = append(slots, s[1])
	}
	src := ""
	if len(source) > 0 {
		src = source[0]
	}
	c.templates = append(c.templates, urlTemplate{Method: method, Raw: raw, Slots: slots, Source: src, harvestIdx: idx})
	return true
}

// normalizeTemplate trims template-literal noise (line breaks inside
// minified bundles).
func normalizeTemplate(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", ""))
}

// harvestWords extracts candidate resource/entity names: generated-client
// entity objects, CRUD method receivers, JSON response keys, and route
// segments. Filtered to safe shapes (no stopwords like http/const/function).
func harvestWords(out string) []string {
	var words []string
	seen := map[string]bool{}
	add := func(w string) {
		w = strings.TrimSpace(w)
		l := strings.ToLower(w)
		if l == "" || seen[l] || stopWords[l] || len(l) < 3 || len(l) > 40 {
			return
		}
		seen[l] = true
		words = append(words, w)
	}
	for _, m := range entityWordRe.FindAllStringSubmatch(out, -1) {
		add(m[1])
	}
	for _, m := range methodWordRe.FindAllStringSubmatch(out, -1) {
		add(m[1])
	}
	for _, m := range jsonKeyRe.FindAllStringSubmatch(out, -1) {
		add(singularize(m[1]))
	}
	for _, m := range routeWordRe.FindAllStringSubmatch(out, -1) {
		for _, seg := range strings.Split(m[1], "/") {
			add(strings.Trim(seg, ":{}"))
		}
	}
	return words
}

// stopWords are JS/HTML vocabulary that must never become endpoint
// segments. Generic web syntax, not target knowledge.
var stopWords = map[string]bool{
	"content": true, "style": true, "class": true, "href": true, "src": true,
	"type": true, "value": true, "name": true, "title": true, "width": true,
	"height": true, "script": true, "sheet": true, "media": true, "font": true,
	"const": true, "function": true, "return": true, "require": true,
	"export": true, "import": true, "default": true, "window": true,
	"document": true, "https": true, "http": true, "localhost": true,
	"static": true, "assets": true, "favicon": true, "index": true,
	"application": true, "javascript": true, "text": true, "image": true,
	"string": true, "object": true, "error": true, "message": true,
	"status": true, "data": true, "code": true, "path": true,
}

// singularize applies one generic plural rule so a JSON key "students"
// matches a template segment "Student". Deliberately small: -ies, -ses,
// -s. It errs on leaving words alone.
func singularize(w string) string {
	l := strings.ToLower(w)
	switch {
	case strings.HasSuffix(l, "ies") && len(w) > 4:
		return w[:len(w)-3] + "y"
	case strings.HasSuffix(l, "ses") && len(w) > 4:
		return w[:len(w)-2]
	case strings.HasSuffix(l, "s") && !strings.HasSuffix(l, "ss") && len(w) > 3:
		return w[:len(w)-1]
	}
	return w
}

// pluralize is the mirror rule for template segments ("app" -> "apps").
func pluralize(w string) string {
	l := strings.ToLower(w)
	if strings.HasSuffix(l, "s") || strings.HasSuffix(l, "y") {
		return w
	}
	return w + "s"
}

// templateMethod finds the request primitive around the template to hint
// the method (fetch("/x") without options = GET; axios.post = POST).
func templateMethod(out, raw string) string {
	i := strings.Index(strings.ToLower(out), strings.ToLower(raw))
	if i < 0 {
		return ""
	}
	ctx := out[maxInt(0, i-80):i]
	l := strings.ToLower(ctx)
	switch {
	case strings.Contains(l, ".post"), strings.Contains(l, "method: \"post\""), strings.Contains(l, "method: 'post'"):
		return "POST"
	case strings.Contains(l, ".put"), strings.Contains(l, "method: \"put\""):
		return "PUT"
	case strings.Contains(l, ".delete"):
		return "DELETE"
	default:
		return "GET"
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func findAll(re interface{ FindAllString(string, int) []string }, s string) []string {
	return re.FindAllString(s, -1)
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Synthesize combines templates with facts into concrete candidates. Every
// candidate carries its derivation; nothing is sent anywhere.
//
// Slot semantics come from the PRECEDING literal segment (generic REST
// shape, no platform knowledge): a plural segment ("apps", "entities",
// "orders") is a collection, so the slot after it is a member - filled with
// observed ids AND, for entity-style collections, with the target's own
// resource names. Everything else falls back to same-output facts.
func (c *Corpus) Synthesize(origin string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	add := func(line string) {
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}

	// Per-template candidate lists, interleaved so a template harvested
	// later (the bundle with the entity registry) is not starved by the
	// first template's variants.
	var perTemplate [][]string
	for _, t := range c.templates {
		perTemplate = append(perTemplate, c.candidatesFor(t, origin))
	}
	// Round-robin interleave, global cap.
	for round := 0; round < 8; round++ {
		for _, list := range perTemplate {
			if round < len(list) {
				add(list[round])
			}
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

// candidatesFor builds one template's probe candidates: the filled base,
// the /api base-path guess, member enumeration and segment swaps.
func (c *Corpus) candidatesFor(t urlTemplate, origin string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(line string) {
		if !seen[line] && len(out) < 6 {
			seen[line] = true
			out = append(out, line)
		}
	}
	segs := strings.Split(strings.Trim(t.Raw, "/"), "/")
	type slotVals struct{ vals []string }
	slots := make([]slotVals, len(segs))
	unresolved := false
	for si, seg := range segs {
		if !strings.Contains(seg, "${") {
			continue
		}
		name := strings.Trim(seg, "${}")
		prev := ""
		for p := si - 1; p >= 0; p-- {
			if !strings.Contains(segs[p], "${") {
				prev = segs[p]
				break
			}
		}
		var vals []string
		switch {
		case idSlotName(name):
			vals = c.idFills(2)
		case prev != "" && looksPlural(prev):
			// A collection slot: observed ids first (concrete, verifiable),
			// then the target's own resource names.
			vals = append(c.idFills(1), c.memberFills(name, prev, 3)...)
		default:
			if v := c.wordFill(name, t.harvestIdx); v != "" {
				vals = []string{v}
			}
		}
		if len(vals) == 0 {
			unresolved = true
		}
		slots[si] = slotVals{vals: vals}
	}
	if unresolved {
		return nil // an unfillable template is a junk candidate
	}

	// Base candidate: the first value of every slot.
	base := append([]string(nil), segs...)
	for si, seg := range segs {
		if strings.Contains(seg, "${") && len(slots[si].vals) > 0 {
			base[si] = slots[si].vals[0]
		}
	}
	baseURL := joinOrigin(origin, "/"+strings.Join(base, "/"))
	label := "template filled from this output"
	if t.Source == "spec" {
		label = "path from the API spec; the spec's example ids are placeholders - this fill uses the observed id"
	}
	add(fmt.Sprintf("GET %s  [%s]", baseURL, label))
	if t.Method != "" && t.Method != "GET" {
		add(fmt.Sprintf("%s %s  [the template's own method; probe with GET first]", t.Method, baseURL))
	}
	// API base-path guess: bundles often build paths against a client base
	// that already includes /api; propose both, the model verifies.
	if !strings.HasPrefix(t.Raw, "/api/") && strings.HasPrefix(t.Raw, "/") && t.Source != "spec" {
		add(fmt.Sprintf("GET %s  [base path guess: /api]", joinOrigin(origin, "/api/"+strings.Join(base, "/"))))
	}
	// Member enumeration: the last multi-value slot lists the corpus's
	// names for that collection, with the discrimination rule attached -
	// a miss on one name is a WRONG NAME, never a closed API.
	for si := len(segs) - 1; si >= 0; si-- {
		if strings.Contains(segs[si], "${") && len(slots[si].vals) > 1 {
			for _, v := range slots[si].vals[1:] {
				variant := append([]string(nil), base...)
				variant[si] = v
				add(fmt.Sprintf("GET %s  [member of %s: a 401 = gated route, \"not found\" = wrong name - either way enumerate the next name]", joinOrigin(origin, "/"+strings.Join(variant, "/")), segs[si]))
			}
			break
		}
	}
	// Two-segment swaps over the LATEST harvest's words: this is how
	// `/api/app-logs/<id>/...` becomes `/api/apps/<id>/entities/<Name>` once
	// the bundle's own vocabulary has been harvested.
	var swappable []int
	for i, seg := range segs {
		if !strings.Contains(seg, "${") && len(seg) >= 3 && !isMarkerSegment(seg) {
			swappable = append(swappable, i)
		}
	}
	if len(swappable) >= 2 {
		i, j := swappable[len(swappable)-2], swappable[len(swappable)-1]
		latest := c.latestWordsLocked()
		combos := 0
		for _, wi := range latest {
			for _, wj := range latest {
				if wi == wj || combos >= 4 {
					continue
				}
				variant := append([]string(nil), base...)
				variant[i], variant[j] = wi, wj
				add(fmt.Sprintf("GET %s  [segment swaps: %s -> %s, %s -> %s]", joinOrigin(origin, "/"+strings.Join(variant, "/")), segs[i], wi, segs[j], wj))
				combos++
			}
		}
	}
	// Single-segment swaps fill the remaining budget.
	for _, i := range swappable {
		seg := segs[i]
		for _, w := range c.swapWords(seg) {
			variant := append([]string(nil), base...)
			variant[i] = w
			add(fmt.Sprintf("GET %s  [segment swap: %s -> %s]", joinOrigin(origin, "/"+strings.Join(variant, "/")), seg, w))
			if len(out) >= 6 {
				break
			}
		}
		if len(out) >= 6 {
			break
		}
	}
	return out
}

// isMarkerSegment: version/api markers never participate in swaps.
func isMarkerSegment(seg string) bool {
	l := strings.ToLower(seg)
	if l == "api" {
		return true
	}
	return len(l) == 2 && l[0] == 'v' && l[1] >= '0' && l[1] <= '9'
}

// latestWords returns the words harvested by the most recent tool output
// (the freshest vocabulary, e.g. the entity registry from a JS bundle).
func (c *Corpus) latestWords() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latestWordsLocked()
}

// latestWordsLocked is latestWords for callers already holding c.mu
// (Synthesize holds it for its whole pass; Mutex is not reentrant).
func (c *Corpus) latestWordsLocked() []string {
	var out []string
	for i := len(c.words) - 1; i >= 0; i-- {
		if c.words[i].idx != c.harvCount-1 {
			break // words are appended in harvest order
		}
		out = append(out, c.words[i].word)
	}
	// newest-first reading order gives oldest-last; reverse for stability
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// idSlotName reports whether a placeholder name says "this is an id".
func idSlotName(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "id") || strings.Contains(l, "key") || strings.Contains(l, "token")
}

// looksPlural is the generic collection marker: the segment ends in a
// plural-looking s. "entities", "apps", "orders", "users".
func looksPlural(seg string) bool {
	l := strings.ToLower(strings.Trim(seg, "/"))
	return strings.HasSuffix(l, "s") && !strings.HasSuffix(l, "ss") && len(l) >= 4
}

// operativeID returns the id the session actually used in its requests:
// the 24-hex id that appears in the most fetched URLs. Data bodies flood
// the general id list with record ids (a 716-row dump carries hundreds of
// id-shaped values, and every harvest PREPENDS its ids), but only the app
// id recurs across real request paths. UUID targets fall back to the same
// frequency rule; with no fetched URLs at all, the OLDEST observed id wins
// (page-source ids beat later data-body ids). Lock-free: callers either
// hold c.mu (idFills) or call before locking (Discovered).
func (c *Corpus) operativeID() string {
	if best := mostFrequentID(c.urls, hex24Re); best != "" {
		return best
	}
	if best := mostFrequentID(c.urls, uuidRe); best != "" {
		return best
	}
	for i := len(c.ids) - 1; i >= 0; i-- {
		if hex24Re.MatchString(c.ids[i]) || uuidRe.MatchString(c.ids[i]) {
			return c.ids[i]
		}
	}
	return ""
}

// mostFrequentID returns the id shape-match that appears in the most
// URLs; ties break toward the id seen first.
func mostFrequentID(urls []string, re interface{ FindAllString(string, int) []string }) string {
	counts := map[string]int{}
	best, bestN := "", 0
	for _, u := range urls {
		for _, m := range findAll(re, u) {
			counts[m]++
			if counts[m] > bestN {
				best, bestN = m, counts[m]
			}
		}
	}
	return best
}

// idFills returns observed ids for id-shaped slots, strongest shape first.
// The operative id (the one used in request paths) leads, so a data-body
// flood of record ids cannot displace the app id from slot fills - the
// note's appId display and the synthesized probe candidates keep pointing
// at the id that actually works.
func (c *Corpus) idFills(cap int) []string {
	out := []string{}
	op := c.operativeID()
	if op != "" {
		out = append(out, op)
		if len(out) >= cap {
			return out
		}
	}
	for _, id := range c.ids {
		if id == op {
			continue
		}
		if hex24Re.MatchString(id) || uuidRe.MatchString(id) {
			out = append(out, id)
			if len(out) >= cap {
				return out
			}
		}
	}
	for _, id := range c.pathIDs {
		if id == op {
			continue
		}
		out = append(out, id)
		if len(out) >= cap {
			return out
		}
	}
	return out
}

// entityVocabulary renders the harvested entity-type names (PascalCase
// words from the bundle's generated client) as the guess list for
// /entities/{Guess} enumeration.
func (c *Corpus) entityVocabulary(cap int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, wf := range c.words {
		if strings.ToUpper(wf.word[:1]) == wf.word[:1] && !stopWords[strings.ToLower(wf.word)] {
			out = append(out, wf.word)
		}
		if len(out) >= cap {
			break
		}
	}
	return out
}

// Discovered returns what the session learned: entity names, the app id
// (24-hex preferred) and the origin — enough to drive a dump or download.
func (c *Corpus) Discovered() map[string]any {
	appID := c.operativeID()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{"entities": c.entityVocabularyLocked(20)}
	if appID != "" {
		out["app_id"] = appID
	}
	if len(c.urls) > 0 {
		out["origin"] = callOriginFromURL(c.urls[0])
	}
	return out
}

// entityVocabularyLocked is entityVocabulary for callers holding c.mu.
func (c *Corpus) entityVocabularyLocked(cap int) []string {
	var out []string
	for _, wf := range c.words {
		if strings.ToUpper(wf.word[:1]) == wf.word[:1] && !stopWords[strings.ToLower(wf.word)] {
			out = append(out, wf.word)
		}
		if len(out) >= cap {
			break
		}
	}
	return out
}

// callOriginFromURL extracts scheme://host from a URL string.
func callOriginFromURL(u string) string {
	if i := strings.Index(u, "://"); i > 0 {
		rest := u[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			return u[:i+3] + rest[:j]
		}
		return u
	}
	return ""
}

// memberFills names members of a collection for an entity-style slot:
// PascalCase words when the corpus has them (generated clients name entity
// types in PascalCase), else lowercase words.
func (c *Corpus) memberFills(slot, prev string, cap int) []string {
	wantPascal := strings.ToUpper(slot[:1]) == slot[:1]
	var pascal, lower []string
	for _, wf := range c.words {
		if stopWords[strings.ToLower(wf.word)] {
			continue
		}
		if strings.ToUpper(wf.word[:1]) == wf.word[:1] {
			pascal = append(pascal, wf.word)
		} else {
			lower = append(lower, wf.word)
		}
	}
	src := pascal
	if len(src) == 0 {
		src = lower
	}
	if !wantPascal && len(pascal) > 0 && len(lower) > 0 {
		// keep the corpus's own case distribution: Pascal names are entity
		// types even for a lowercase-minified slot.
		src = pascal
	}
	out := []string{}
	for _, w := range src {
		if !strings.EqualFold(w, prev) && !strings.EqualFold(singularize(w), prev) {
			out = append(out, w)
		}
		if len(out) >= cap {
			break
		}
	}
	return out
}

// noteFill is the display fill for the note's slot lines: same-output or
// earlier facts only - a later harvest must not claim to define a slot it
// arrived after ("pageName <- Student" would be a lie about provenance).
func (c *Corpus) noteFill(slot string, templateIdx int) string {
	if idSlotName(slot) {
		if ids := c.idFills(1); len(ids) > 0 {
			return ids[0]
		}
	}
	for _, wf := range c.words {
		if wf.idx > templateIdx {
			continue
		}
		if strings.EqualFold(wf.word, slot) || strings.EqualFold(pluralize(wf.word), slot) || strings.EqualFold(singularize(wf.word), slot) {
			return wf.word
		}
	}
	for _, wf := range c.words {
		if wf.idx <= templateIdx && !stopWords[strings.ToLower(wf.word)] {
			return wf.word
		}
	}
	return "<" + slot + ">"
}

// wordFill is the single-value fill for plain name slots.
func (c *Corpus) wordFill(slot string, templateIdx int) string {
	for _, wf := range c.words {
		if strings.EqualFold(wf.word, slot) || strings.EqualFold(pluralize(wf.word), slot) || strings.EqualFold(singularize(wf.word), slot) {
			return wf.word
		}
	}
	same, earlier, later := "", "", ""
	for _, wf := range c.words {
		switch {
		case wf.idx == templateIdx:
			if same == "" {
				same = wf.word
			}
		case wf.idx < templateIdx:
			if earlier == "" {
				earlier = wf.word
			}
		case later == "":
			later = wf.word
		}
	}
	for _, v := range []string{same, earlier, later} {
		if v != "" && !stopWords[strings.ToLower(v)] {
			return v
		}
	}
	return ""
}

// fillFor picks the best corpus fact for one template slot. Preference:
// id-named slots take observed ids (24-hex, then uuid, then id-keyed JSON
// values); other slots take resource words, preferring facts from the SAME
// output as the template, then earlier outputs, then later ones (a response
// that arrived after the template must not silently define its fill).
func (c *Corpus) fillFor(slot string, templateIdx int) string {
	l := strings.ToLower(slot)
	if strings.Contains(l, "id") || strings.Contains(l, "key") || strings.Contains(l, "token") {
		for _, id := range c.ids {
			if hex24Re.MatchString(id) {
				return id
			}
		}
		for _, id := range c.ids {
			if uuidRe.MatchString(id) {
				return id
			}
		}
		for _, id := range c.pathIDs {
			if !strings.Contains(l, strings.ToLower(id)) && id != "" {
				return id
			}
		}
		return "<" + slot + ">"
	}
	// Morphological match wins regardless of harvest order.
	for _, wf := range c.words {
		if strings.EqualFold(wf.word, slot) || strings.EqualFold(pluralize(wf.word), slot) || strings.EqualFold(singularize(wf.word), slot) {
			return wf.word
		}
	}
	same, earlier, later := "", "", ""
	for _, wf := range c.words {
		switch {
		case wf.idx == templateIdx:
			if same == "" {
				same = wf.word
			}
		case wf.idx < templateIdx:
			if earlier == "" {
				earlier = wf.word
			}
		case later == "":
			later = wf.word
		}
	}
	for _, v := range []string{same, earlier, later} {
		if v != "" {
			return v
		}
	}
	return "<" + slot + ">"
}

// swapWords lists corpus words that could replace one literal segment,
// case-style matched (kebab/lower segments get lowercase words; Pascal
// segments get Pascal words), including the generic plural rule. Marker
// segments (api, v2) are never offered as targets.
func (c *Corpus) swapWords(seg string) []string {
	lower := !strings.ContainsAny(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	out := []string{}
	seen := map[string]bool{}
	consider := func(w string) {
		w = strings.TrimSpace(w)
		if w == "" || strings.EqualFold(w, seg) || isMarkerSegment(w) || len(w) < 3 {
			return
		}
		if lower {
			w = strings.ToLower(w)
			// offer both singular and plural forms: "app" -> apps, app
			for _, cand := range []string{w, pluralize(w)} {
				if !seen[cand] && cand != strings.ToLower(seg) {
					seen[cand] = true
					out = append(out, cand)
				}
			}
			return
		}
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	// The template's own neighboring words rank first: sibling resources
	// usually share the API's vocabulary.
	for _, t := range c.templates {
		for _, seg2 := range strings.Split(strings.Trim(t.Raw, "/"), "/") {
			if !strings.Contains(seg2, "${") && seg2 != seg {
				consider(seg2)
			}
		}
	}
	for _, wf := range c.words {
		consider(wf.word)
		if lower {
			consider(singularize(wf.word))
		}
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// detailCandidates proposes the Round 2 shape: a successful COLLECTION
// response (an array/object carrying id-keyed values) implies the
// single-record route. Ids already used as the URL's own last segment are
// skipped (that would be /8451/8451).
func (c *Corpus) detailCandidates(lastURL, out string) []string {
	if lastURL == "" {
		return nil
	}
	// Only a real id-keyed collection response earns detail candidates: a
	// login page that happens to contain a 24-hex id is not a collection.
	if !pathIDStrRe.MatchString(out) && !pathIDNumRe.MatchString(out) {
		return nil
	}
	var pool []string
	pool = append(pool, c.pathIDs...)
	pool = append(pool, c.ids...)
	if len(pool) == 0 {
		return nil
	}
	trimmed := strings.TrimRight(lastURL, "/")
	self := trimmed
	if i := strings.LastIndex(trimmed, "/"); i >= 0 {
		self = trimmed[i+1:]
	}
	var result []string
	for _, id := range pool {
		if id == self || len(result) >= 2 {
			continue
		}
		result = append(result, fmt.Sprintf("GET %s/%s  [detail shape: the collection returned objects with ids]", trimmed, id))
	}
	return result
}

// Note renders the transcript note for one tool result: templates (with
// unfilled-slot recovery steps), slot fills and probe candidates. Empty
// when this output taught nothing.
func (c *Corpus) Note(origin, lastURL, out string) string {
	c.harvest(out)
	c.harvestCall(lastURL)
	if !c.harvested() {
		return ""
	}
	// The template section ALWAYS renders when templates exist: a template
	// whose slots are not observed yet is an instruction ("fetch the login
	// page, copy the id"), not a dead candidate. Capped so a large spec's
	// route inventory cannot flood the transcript.
	templates := c.Templates()
	if len(templates) > 6 {
		templates = templates[:6]
	}
	// Rung 4 instruction: the bundles seen in page sources carry the route
	// and entity vocabulary - name them explicitly until they are fetched.
	bundles := c.unfetchedBundles()
	cands := c.Synthesize(origin)
	if lastURL != "" {
		cands = append(cands, c.detailCandidates(lastURL, out)...)
	}
	if len(templates) == 0 && len(cands) == 0 && len(bundles) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[chat note] URL templates and probe candidates (verify each with http; report the real status; 401/403 means the endpoint needs a session):\n")
	if len(bundles) > 0 {
		fmt.Fprintf(&b, "  BUNDLES to fetch first (route and entity names live in the bundle, not this page): %s\n", strings.Join(bundles, ", "))
	}
	for _, t := range templates {
		slots := []string{}
		unfilled := []string{}
		for _, slot := range t.Slots {
			fill := c.noteFill(slot, t.harvestIdx)
			slots = append(slots, fmt.Sprintf("%s <- %s", slot, fill))
			if strings.HasPrefix(fill, "<") {
				unfilled = append(unfilled, fmt.Sprintf("%s (fetch the target's root or login page with http and copy the %s-shaped id from its source)", slot, "24-hex or uuid"))
			}
		}
		if len(unfilled) > 0 {
			fmt.Fprintf(&b, "  %s %s\n    unfilled: %s\n", orDefaultStr(t.Method, "GET"), t.Raw, strings.Join(unfilled, "; "))
			continue
		}
		if len(slots) > 0 {
			fmt.Fprintf(&b, "  %s %s  (%s)\n", orDefaultStr(t.Method, "GET"), t.Raw, strings.Join(slots, ", "))
		} else {
			fmt.Fprintf(&b, "  %s %s\n", orDefaultStr(t.Method, "GET"), t.Raw)
		}
	}
	// The harvested entity vocabulary: the model guesses from THIS list, not
	// from its imagination.
	if vocab := c.entityVocabulary(12); len(vocab) > 0 {
		fmt.Fprintf(&b, "  ENTITY NAMES harvested from the target's own bundle (try these against /entities/{Guess}): %s\n", strings.Join(vocab, ", "))
	}
	for i, cand := range cands {
		if i >= 8 {
			fmt.Fprintf(&b, "  ... %d more candidates omitted\n", len(cands)-8)
			break
		}
		fmt.Fprintf(&b, "  %d. %s\n", i+1, cand)
	}
	note := b.String()
	c.mu.Lock()
	same := note == c.lastNote
	c.lastNote = note
	c.mu.Unlock()
	if same {
		return "" // no new knowledge, no repeated lecture
	}
	return note
}

// Templates snapshots the corpus templates.
func (c *Corpus) Templates() []urlTemplate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]urlTemplate(nil), c.templates...)
}

// harvested reports whether the corpus learned anything at all.
func (c *Corpus) harvested() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ids) > 0 || len(c.words) > 0 || len(c.templates) > 0
}

func joinOrigin(origin, path string) string {
	if origin == "" {
		return path
	}
	return strings.TrimRight(origin, "/") + path
}

func orDefaultStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// regexpMustCompile is a local alias so the pattern block reads like the
// rest of the package.
func regexpMustCompile(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}

// FillCandidates returns up to limit concrete, fully-resolved GET probe
// URLs (no labels): the filled base candidates, entity-collection routes
// first. These are what the harness auto-probes when the operator asks for
// data extraction - the model no longer has to copy them.
func (c *Corpus) FillCandidates(origin string, limit int) []string {
	all := c.Synthesize(origin)
	var entityFirst, rest []string
	for _, line := range all {
		url := strings.TrimPrefix(line, "GET ")
		if i := strings.Index(url, "  ["); i >= 0 {
			url = url[:i]
		}
		if !strings.HasPrefix(url, "http") && !strings.HasPrefix(url, "/") {
			continue
		}
		if strings.Contains(url, "<") { // an unfilled slot: not probeable
			continue
		}
		if strings.Contains(url, "/entities/") {
			entityFirst = append(entityFirst, url)
		} else {
			rest = append(rest, url)
		}
	}
	out := append(entityFirst, rest...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// entityProbes narrows fill candidates to the DATA routes (entity
// collections): speculative segment swaps and analytics paths are noise for
// the auto-probe. Nil until an entity route has actually resolved - the
// caller then retries on the next tool result.
func entityProbes(candidates []string) []string {
	var out []string
	for _, u := range candidates {
		if strings.Contains(u, "/entities/") && !strings.Contains(u, "<") {
			out = append(out, u)
		}
	}
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

// callOrigin extracts the scheme://host for corpus candidate URLs: a
// template harvested from t.example's page source is probed on t.example.
func callOrigin(call *policy.Call) string {
	u := call.URL
	if u == "" && len(call.Command) > 0 {
		for _, a := range call.Command {
			if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
				u = a
				break
			}
		}
	}
	if i := strings.Index(u, "://"); i > 0 {
		rest := u[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			return u[:i+3] + rest[:j]
		}
		return u
	}
	return ""
}
