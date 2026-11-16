// Package brain builds and maintains the scanner's per-scan mental map of
// the target (core.TargetModel): what the target runs, how authentication
// behaves, what each parameter means, and how noisy responses are. Attack
// modules read the model to form hypotheses instead of guessing; the
// console renders it so a human can audit the reasoning.
package brain

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// ClassifyParam infers what a parameter DOES from its name, where it
// lives, and an observed sample value. The result carries the reason so
// the console (and the user) can audit every classification.
func ClassifyParam(url, name, in, sample string) core.ParamSem {
	p := core.ParamSem{URL: url, Name: name, In: in, Shape: valueShape(sample)}
	p.Role, p.Why, p.Prior = classify(name, sample, p.Shape)
	return p
}

// classify is the ordered rule chain: the first strong name match wins;
// the value shape refines or falls back to weaker numeric/shape-only
// conclusions.
func classify(name, sample, shape string) (core.ParamRole, string, float64) {
	n := strings.ToLower(name)

	// session/token-ish: never attack these blindly, but worth knowing
	if matchAny(n, "token", "csrf", "_token", "nonce", "session", "sess", "sid", "xsrf", "auth", "api_key", "apikey", "access_key", "secret") || shape == "jwt" {
		return core.RoleToken, fmt.Sprintf("name %q looks token-like / value shape %s", name, shape), 0.65
	}

	// navigation targets: open-redirect / SSRF attack surface
	if matchAny(n, "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to", "next", "goto", "dest", "destination", "continue", "callback", "rurl", "forward", "target", "link") {
		return core.RoleRedirect, fmt.Sprintf("name %q is a known navigation-target parameter", name), 0.85
	}
	if n == "url" || n == "uri" || strings.HasSuffix(n, "_url") || strings.HasSuffix(n, "_uri") || strings.HasSuffix(n, "link") {
		if shape == "url" || shape == "path" || sample == "" {
			return core.RoleRedirect, fmt.Sprintf("name %q carries a URL (shape %s)", name, shape), 0.75
		}
	}

	// file/path references: LFI / path traversal surface
	if matchAny(n, "file", "filepath", "file_name", "filename", "path", "doc", "document", "download", "attachment", "include", "require", "load") || strings.HasSuffix(n, "_file") {
		return core.RoleFile, fmt.Sprintf("name %q references a file/path", name), 0.8
	}

	// view/template pickers: template injection / exposure surface
	if matchAny(n, "template", "view", "layout", "theme", "skin", "page_id", "tpl") {
		return core.RoleTemplate, fmt.Sprintf("name %q selects a view/template", name), 0.7
	}

	// sort/order directives: ORDER BY injection surface regular scanners miss
	if matchAny(n, "sort", "sortby", "sort_by", "order", "orderby", "order_by", "dir", "direction", "column", "col", "field") {
		return core.RoleSort, fmt.Sprintf("name %q is a sort/order directive (ORDER BY context)", name), 0.8
	}

	// email
	if n == "email" || n == "mail" || strings.HasSuffix(n, "_email") || strings.HasSuffix(n, "_mail") || shape == "email" {
		return core.RoleEmail, fmt.Sprintf("name %q / shape %s indicate an email field", name, shape), 0.8
	}

	// object identifiers: the IDOR surface. Checked BEFORE the user-ref
	// rule because "user_id" identifies a user's *record* (IDOR applies),
	// while "username" is a plain user reference.
	if idish(n) && (sample == "" || shape == "numeric" || shape == "uuid" || shape == "hex" || shape == "alnum-id") {
		return core.RoleObjectID, fmt.Sprintf("name %q matches identifier patterns and value shape is %s", name, shape), 0.75
	}
	if shape == "uuid" || shape == "hex" || (shape == "numeric" && len(sample) >= 3) {
		// unnamed but value screams identifier
		return core.RoleObjectID, fmt.Sprintf("value shape %s (len %d) without a keyword name - likely an identifier", shape, len(sample)), 0.5
	}

	// user references
	if matchAny(n, "user", "username", "user_name", "login", "account", "profile", "member", "customer", "employee") || strings.HasSuffix(n, "user") {
		return core.RoleUserRef, fmt.Sprintf("name %q references a user account", name), 0.7
	}

	// search
	if matchAny(n, "q", "s", "search", "query", "keyword", "keywords", "term", "find", "key", "text", "searchterm", "word") {
		return core.RoleSearch, fmt.Sprintf("name %q is a known search parameter", name), 0.8
	}

	// filters/categories
	if matchAny(n, "category", "cat", "type", "tag", "tags", "filter", "status", "group", "kind", "label") || strings.HasSuffix(n, "_id") && shape == "numeric" {
		return core.RoleFilter, fmt.Sprintf("name %q filters/categorizes results", name), 0.6
	}

	// paging
	if matchAny(n, "page", "p", "offset", "start", "limit", "per_page", "size", "count", "rows", "pageindex", "pagenum") {
		return core.RolePaging, fmt.Sprintf("name %q controls paging", name), 0.75
	}

	// language
	if matchAny(n, "lang", "language", "locale", "l") {
		return core.RoleLanguage, fmt.Sprintf("name %q selects a locale", name), 0.7
	}

	// booleans
	if matchAny(n, "is_", "has_", "show", "hide", "enabled", "disabled", "active", "debug", "admin", "test") ||
		(shape == "boolean" && (strings.HasSuffix(n, "flag") || len(n) <= 4)) {
		return core.RoleBoolean, fmt.Sprintf("name %q / shape %s indicate a flag", name, shape), 0.6
	}

	// bare numeric without any other signal
	if shape == "numeric" {
		return core.RoleNumeric, "value is numeric, no stronger signal from the name", 0.4
	}
	return core.RoleFreeText, "no name or shape signal - treated as free text", 0.3
}

// idish matches identifier-suggesting parameter names, much wider than the
// old ^(id|user_id|...)$ regex: everything ending in _id, -suffixed id
// words, and common record words.
func idish(n string) bool {
	if n == "id" || n == "no" || n == "num" || n == "number" || n == "code" || n == "ref" || n == "reference" {
		return true
	}
	if strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id") && len(n) > 4 && !matchAny(n, "valid", "paid") {
		return true
	}
	if strings.HasSuffix(n, "no") && len(n) > 3 { // orderno, invoiceno
		return true
	}
	return matchAny(n, "record", "item", "object", "entity", "doc", "invoice", "order", "ticket", "post", "article", "product", "course", "lesson", "student", "grade", "message", "comment")
}

func matchAny(n string, words ...string) bool {
	for _, w := range words {
		if n == w || n == strings.ReplaceAll(w, "_", "") || strings.HasPrefix(n, w+"_") || strings.HasPrefix(n, w+"-") || strings.HasPrefix(n, w+" ") || strings.Contains(n, "_"+w) || strings.Contains(n, w+"_") {
			return true
		}
	}
	return false
}

var (
	reNumeric  = regexp.MustCompile(`^\d+$`)
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex      = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reJWT      = regexp.MustCompile(`^ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.?[A-Za-z0-9_-]*$`)
	reEmail    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	reURLShape = regexp.MustCompile(`^(https?://|/|\.+/)`)
	reAlnumID  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,24}$`)
)

// valueShape names the observed shape of a sample value.
func valueShape(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return "empty"
	case reJWT.MatchString(v):
		return "jwt"
	case reUUID.MatchString(v):
		return "uuid"
	case reEmail.MatchString(v):
		return "email"
	case reNumeric.MatchString(v):
		return "numeric"
	case reHex.MatchString(v):
		return "hex"
	case reURLShape.MatchString(v):
		return "url"
	case strings.ContainsAny(v, "/\\."):
		return "path"
	case v == "0" || v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "false") || strings.EqualFold(v, "yes") || strings.EqualFold(v, "no"):
		return "boolean"
	case reAlnumID.MatchString(v):
		return "alnum-id"
	case reBase64ish(v):
		return "base64"
	default:
		return "text"
	}
}

func reBase64ish(v string) bool {
	if len(v) < 20 {
		return false
	}
	for _, r := range v {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
