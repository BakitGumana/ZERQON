package detection

import (
	"regexp"
	"strings"
)

// Response intelligence: read what the server DID with special characters
// and templates. This is the "noticing" half of the adaptive engine - the
// mutation layer (modules) reads these profiles to construct the next
// payload instead of firing a fixed list.

// CharCanary is the alphabet sent to profile a parameter: every character
// that matters for SQL/XSS/template breakouts, in one probe.
const CharCanary = `'"\` + "`" + `<>{}[]$;=/*!?#%& ()`

// charEncodings maps a character to the encodings servers commonly emit
// for it. If the raw char is absent but an encoding is present, the char
// was encoded - and WHICH encoding names the framework's behavior.
var charEncodings = map[byte][]string{
	'\'': {"%27", "&#39;", "&#x27;", "\\'", "&apos;"},
	'"':  {"%22", "&quot;", "\\\"", "&#34;"},
	'<':  {"%3C", "%3c", "&lt;", "\\u003c"},
	'>':  {"%3E", "%3e", "&gt;"},
	'&':  {"%26", "&amp;"},
	'(':  {"%28"},
	')':  {"%29"},
	'[':  {"%5B", "%5b"},
	']':  {"%5D", "%5d"},
	'=':  {"%3D", "%3d"},
	';':  {"%3B", "%3b"},
	' ':  {"%20", "+", "&nbsp;"},
	'/':  {"%2F", "%2f"},
	'\\': {"%5C", "%5c"},
	'{':  {"%7B", "%7b"},
	'}':  {"%7D", "%7d"},
}

// reflectionRegion extracts the window around the marker where the canary
// landed. Empty when the marker is absent.
func reflectionRegion(body, marker, alphabet string) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return ""
	}
	start := idx - 2*len(alphabet) - 80
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + 80
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

// charCounts counts every byte occurrence in a region.
func charCounts(region string) map[byte]int {
	counts := map[byte]int{}
	for i := 0; i < len(region); i++ {
		counts[region[i]]++
	}
	return counts
}

// CharSurvivalDiff compares the reflection region of a marker-only probe
// (baseline) against a canary probe carrying the alphabet: only characters
// the canary INTRODUCED (more occurrences than the baseline region had)
// count as survived/encoded - the page's own markup existed in both
// regions and is excluded. Char-level, because a surviving char often
// rides inside a larger token (ok()).
func CharSurvivalDiff(baselineBody, canaryBody, alphabet, marker string) (survived, stripped string, encoded map[byte]string) {
	encoded = map[byte]string{}
	baseRegion := reflectionRegion(baselineBody, marker, alphabet)
	cnRegion := reflectionRegion(canaryBody, marker, alphabet)
	baseCounts := charCounts(baseRegion)
	canCounts := charCounts(cnRegion)
	lowerCn := strings.ToLower(cnRegion)
	lowerBase := strings.ToLower(baseRegion)

	introducedChar := func(c byte) bool { return canCounts[c] > baseCounts[c] }
	introducedSub := func(s string) bool { return strings.Count(lowerCn, s) > strings.Count(lowerBase, s) }

	for i := 0; i < len(alphabet); i++ {
		c := alphabet[i]
		if introducedChar(c) {
			survived += string(c)
			continue
		}
		found := ""
		for _, enc := range charEncodings[c] {
			if introducedSub(enc) {
				found = enc
				break
			}
		}
		if found != "" {
			encoded[c] = found
		} else {
			stripped += string(c)
		}
	}
	// encoding residue: ';', '#', '&' introduced by the encoding strings
	// themselves (e.g. &#39;) are byproducts, not survived characters -
	// drop any survived char fully explained by the matched encodings
	residue := ""
	for _, enc := range encoded {
		residue += enc
	}
	resCounts := charCounts(residue)
	clean := ""
	for i := 0; i < len(survived); i++ {
		c := survived[i]
		if canCounts[c] > baseCounts[c] && resCounts[c] >= canCounts[c]-baseCounts[c] {
			continue // every introduction is explained by an encoding string
		}
		clean += string(c)
	}
	return clean, stripped, encoded
}

// TemplateProbe is one template-math canary.
type TemplateProbe struct {
	Tmpl   string
	Result string
	Engine string
}

// TemplateProbes returns the template-math canaries (exported: the SSTI
// module iterates them).
func TemplateProbes() []TemplateProbe {
	return []TemplateProbe{
		{"{{7*'7'}}", "7777777", "jinja2/twig"},
		{"${7*'7'}", "7777777", "freemarker/velocity"},
		{"<%= 7*'7' %>", "7777777", "erb/ejs"},
		{"#{7*'7'}", "7777777", "ruby"},
	}
}

var templateProbes = TemplateProbes()

// DetectTemplateMath reports the template engine that EVALUATED a math
// canary in the body, or "". The raw template must be absent: an
// unrendered `{{7*'7'}}` reflecting literally is safe, not SSTI.
func DetectTemplateMath(body, sentTemplate string) string {
	lower := strings.ToLower(body)
	if strings.Contains(lower, strings.ToLower(sentTemplate)) {
		return "" // reflected literally: not evaluated
	}
	for _, tp := range templateProbes {
		if tp.Tmpl == sentTemplate && strings.Contains(body, tp.Result) {
			return tp.Engine
		}
	}
	return ""
}

// schemaHintRes pulls identifiers leaked in error text: table names,
// column names, file paths. A pentester reads these to write the next
// payload ("unknown column wp_users.pass" names the prefix AND schema).
var schemaHintRes = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(?i)(?:from|into|table|update)\s+["'` + "`" + `]?([a-z_][\w.]{2,40})["'` + "`" + `]?`), "table"},
	{regexp.MustCompile(`(?i)unknown column ["'` + "`" + `]?([\w.]{2,60})["'` + "`" + `]?`), "column"},
	{regexp.MustCompile(`(?i)no such (?:table|column)[:\s]+([\w.]{2,60})`), "sqlite-name"},
	{regexp.MustCompile(`((?:[a-zA-Z]:)?(?:[/\\][\w .-]+){2,8}\.(?:php|py|rb|java|go|asp|js))`), "path"},
}

// SchemaHints extracts leaked identifiers from an error body.
func SchemaHints(body string) []string {
	var out []string
	for _, h := range schemaHintRes {
		if m := h.re.FindStringSubmatch(body); len(m) > 1 {
			out = append(out, h.kind+": "+m[1])
			if len(out) >= 4 {
				break
			}
		}
	}
	return out
}
