package knowledge

import (
	"net/url"
	"regexp"
	"strings"
)

// ProvenFinding is a finding whose proof the evidence verifier accepted. The
// finding itself stays in the evidence store; the graph only records which one
// confirmed a coverage cell.
type ProvenFinding struct {
	ID    string
	Title string
	URL   string
}

// vulnClasses names a vulnerability class from plain text. Classes are kept
// narrow on purpose: proof of one must never read as proof of its neighbor.
var vulnClasses = []struct {
	name string
	re   *regexp.Regexp
}{
	{"sqli", regexp.MustCompile(`\bsqli\b|\bsql[- ]injecti|\bsql[- ]injectable|\bcwe-89\b`)},
	{"nosqli", regexp.MustCompile(`\bnosqli\b|\bnosql[- ]injecti`)},
	{"xss", regexp.MustCompile(`\bxss\b|\bcross[- ]site[- ]scripting\b|\bcwe-79\b`)},
	{"csrf", regexp.MustCompile(`\bcsrf\b|\bcross[- ]site request forgery\b`)},
	{"ssrf", regexp.MustCompile(`\bssrf\b|\bserver[- ]side request forgery\b`)},
	{"ssti", regexp.MustCompile(`\bssti\b|\btemplate injection\b`)},
	{"xxe", regexp.MustCompile(`\bxxe\b|\bxml external entit`)},
	{"rce", regexp.MustCompile(`\brce\b|\bremote code execution\b|\bcommand injection\b`)},
	{"traversal", regexp.MustCompile(`\b(path|directory) traversal\b|\blfi\b|\blocal file inclusion\b|\barbitrary file read\b`)},
	{"open_redirect", regexp.MustCompile(`\bopen redirect`)},
	{"cors", regexp.MustCompile(`\bcors\b`)},
	{"clickjacking", regexp.MustCompile(`\bclickjacking\b|\bx-frame-options\b`)},
	{classAccessControl, regexp.MustCompile(`\bidor\b|\bbola\b|\binsecure direct object\b|\bbroken access control\b`)},
	{"graphql_introspection", regexp.MustCompile(`\bgraphql\b.*\bintrospection\b|\bintrospection\b.*\bgraphql\b`)},
	{"exposed_env", regexp.MustCompile(`(^|[^\w])\.env\b`)},
	{"exposed_vcs", regexp.MustCompile(`(^|[^\w])\.(git|svn|hg)\b|\b(git|vcs) metadata\b`)},
	{"exposed_backup", regexp.MustCompile(`\bbackup (file|archive|artifact|or )|\bbackups?\b.*\b(retrievable|exposed|readable|downloadable)\b`)},
	{"default_credentials", regexp.MustCompile(`\bdefault (credential|password|login)`)},
}

func classesIn(text string) map[string]bool {
	text = strings.ToLower(text)
	out := map[string]bool{}
	for _, c := range vulnClasses {
		if c.re.MatchString(text) {
			out[c.name] = true
		}
	}
	return out
}

var (
	urlOriginRe = regexp.MustCompile(`https?://[^/\s"'<>]+`)
	pathRe      = regexp.MustCompile("(?:^|[\\s\"'`(=])(/[\\w.~%-][\\w.~%/-]*)")
)

// pathsIn lists the URL paths a text names, lower-cased and without the
// trailing slash. The bare root names nothing in particular.
func pathsIn(text string) []string {
	var out []string
	for _, m := range pathRe.FindAllStringSubmatch(urlOriginRe.ReplaceAllString(text, " "), -1) {
		if p := strings.ToLower(strings.TrimRight(m[1], "/.")); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// classAccessControl is the one class whose proof also needs an auth-matrix
// attempt before it confirms a cell.
const classAccessControl = "access_control"

// answers returns the vulnerability class in which the finding answers the
// coverage question with yes, or "" when it does not.
//
// A pass proves whatever it stumbles on, so proof alone is not enough: a
// question about SQL injection is not settled by a verified CORS issue. The
// question must name exactly one class and the finding must be of it; when the
// question names a path, the finding must be on it. Everything else, open
// questions like "what does the host expose?" included, stays unconfirmed.
func (f ProvenFinding) answers(question string) string {
	asked := classesIn(question)
	if len(asked) != 1 {
		return ""
	}
	match := ""
	for class := range classesIn(f.Title) {
		if asked[class] {
			match = class
		}
	}
	if match == "" {
		return ""
	}
	want := pathsIn(question)
	if len(want) == 0 {
		return match
	}
	have := pathsIn(f.Title)
	if u, err := url.Parse(f.URL); err == nil && u.Path != "" {
		have = append(have, strings.ToLower(strings.TrimRight(u.Path, "/")))
	}
	for _, w := range want {
		for _, h := range have {
			if h == w || strings.HasPrefix(h, w+"/") {
				return match
			}
		}
	}
	return ""
}
