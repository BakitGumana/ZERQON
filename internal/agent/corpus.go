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
	harvestIdx int
}

// wordFact is one resource/entity word plus the harvest that produced it.
type wordFact struct {
	word string
	idx  int
}

// sessionCorpus accumulates typed facts for one chat Run. Methods are
// mutex-guarded because the harvester runs inside the model loop while
// emission reads the note.
type sessionCorpus struct {
	mu        sync.Mutex
	ids       []string // 24-hex first, then UUIDs (observed order)
	pathIDs   []string // id-KEYED values from JSON ("orderId":"8451")
	words     []wordFact
	wordsSeen map[string]bool
	templates []urlTemplate
	urls      []string // real URLs that were actually fetched
	lastNote  string
	harvCount int
}

func newSessionCorpus() *sessionCorpus {
	return &sessionCorpus{wordsSeen: map[string]bool{}}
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

	// fetchTemplateRe captures placeholder-bearing URL strings handed to the
	// common JS request primitives. Syntax of the web, nothing else.
	fetchTemplateRe = regexpMustCompile("(?i)(?:fetch|axios(?:\\.[a-z]+)?|\\$\\.(?:get|post|put|delete|patch)|xmlhttprequest\\.open)\\s*\\(\\s*[\"'`]([^\"'`]*)[\"'`]")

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
func (c *sessionCorpus) harvestCall(url string) {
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
func (c *sessionCorpus) harvest(out string) bool {
	if strings.TrimSpace(out) == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := c.harvCount
	c.harvCount++
	newFacts := false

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
		raw := strings.TrimSpace(m[1])
		if !strings.Contains(raw, "${") || !strings.HasPrefix(raw, "/") {
			continue // relative-to-path or fully literal strings are not templates
		}
		if c.seenTemplate(raw) {
			continue
		}
		slots := []string{}
		for _, s := range slotRe.FindAllStringSubmatch(raw, -1) {
			slots = append(slots, s[1])
		}
		c.templates = append(c.templates, urlTemplate{Method: templateMethod(out, m[1]), Raw: raw, Slots: slots, harvestIdx: idx})
		newFacts = true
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
	return newFacts
}

func (c *sessionCorpus) seenTemplate(raw string) bool {
	for _, t := range c.templates {
		if t.Raw == raw {
			return true
		}
	}
	return false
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
func (c *sessionCorpus) Synthesize(origin string) []string {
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

	for _, t := range c.templates {
		fills := map[string]string{}
		unresolved := false
		for _, slot := range t.Slots {
			v := c.fillFor(slot, t.harvestIdx)
			fills[slot] = v
			if strings.HasPrefix(v, "<") {
				unresolved = true
			}
		}
		if unresolved {
			continue // an unfilled slot is a junk candidate; honesty beats noise
		}
		url := t.Raw
		for slot, val := range fills {
			url = strings.ReplaceAll(url, "${"+slot+"}", val)
		}
		full := joinOrigin(origin, url)
		// 1. The template itself, filled (its own method, then GET).
		if t.Method != "" && t.Method != "GET" {
			add(fmt.Sprintf("%s %s  [%s]", t.Method, full, "the template's own method; probe with GET first"))
		}
		add(fmt.Sprintf("GET %s  [%s]", full, "template filled from this output"))

		// 2. Segment swaps: replace one literal path segment with corpus
		// words (case-style matched). This is how a sibling surface is
		// proposed without knowing the platform. Variants keep their other
		// slots as ${...} - the note's slot-fill lines say what to fill.
		segs := strings.Split(strings.Trim(t.Raw, "/"), "/")
		for i, seg := range segs {
			if strings.Contains(seg, "${") || len(seg) < 3 {
				continue
			}
			for _, w := range c.swapWords(seg) {
				variant := segs
				variant[i] = w
				cand := joinOrigin(origin, "/"+strings.Join(variant, "/"))
				add(fmt.Sprintf("GET %s  [segment swap: %s -> %s]", cand, seg, w))
				if len(out) >= 10 {
					break
				}
			}
			if len(out) >= 10 {
				break
			}
		}
		if len(out) >= 10 {
			break
		}
	}
	return out
}

// fillFor picks the best corpus fact for one template slot. Preference:
// id-named slots take observed ids (24-hex, then uuid, then id-keyed JSON
// values); other slots take resource words, preferring facts from the SAME
// output as the template, then earlier outputs, then later ones (a response
// that arrived after the template must not silently define its fill).
func (c *sessionCorpus) fillFor(slot string, templateIdx int) string {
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
// segments get Pascal words), including the generic plural rule.
func (c *sessionCorpus) swapWords(seg string) []string {
	lower := !strings.ContainsAny(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	out := []string{}
	seen := map[string]bool{}
	consider := func(w string) {
		w = strings.TrimSpace(w)
		if w == "" || strings.EqualFold(w, seg) {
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
func (c *sessionCorpus) detailCandidates(lastURL, out string) []string {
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

// synthNote renders the transcript note for one tool result: templates,
// slot fills and probe candidates. Empty when this output taught nothing.
func (c *sessionCorpus) synthNote(origin, lastURL, out string) string {
	c.harvest(out)
	c.harvestCall(lastURL)
	if !c.harvested() {
		return ""
	}
	cands := c.Synthesize(origin)
	if lastURL != "" {
		cands = append(cands, c.detailCandidates(lastURL, out)...)
	}
	if len(cands) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[chat note] URL templates and probe candidates (verify each with http; report the real status; 401/403 means the endpoint needs a session):\n")
	for _, t := range c.Templates() {
		slots := []string{}
		for _, slot := range t.Slots {
			slots = append(slots, fmt.Sprintf("%s <- %s", slot, c.fillFor(slot, t.harvestIdx)))
		}
		if len(slots) > 0 {
			fmt.Fprintf(&b, "  %s %s  (%s)\n", orDefaultStr(t.Method, "GET"), t.Raw, strings.Join(slots, ", "))
		} else {
			fmt.Fprintf(&b, "  %s %s\n", orDefaultStr(t.Method, "GET"), t.Raw)
		}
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
func (c *sessionCorpus) Templates() []urlTemplate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]urlTemplate(nil), c.templates...)
}

// harvested reports whether the corpus learned anything at all.
func (c *sessionCorpus) harvested() bool {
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
