// Package detection implements the v2 verification engine: every module
// emits a Candidate, and this package decides — with calibrated confidence
// and an honest verdict — whether it becomes a Finding.
//
// Pipeline: triage memory → normalization → fuzzy baseline diff →
// reproducibility re-sends → WAF check → calibrated confidence → verdict.
package detection

import (
	"regexp"
	"strings"
)

// Patterns matching content that changes on every request and must never
// influence a baseline/payload comparison.
var volatilePatterns = []*regexp.Regexp{
	// dates and times (ISO, slash format, RFC 1123 fragments)
	regexp.MustCompile(`\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?`),
	regexp.MustCompile(`\d{2}/\d{2}/\d{4}`),
	// unix timestamps (10-13 digits)
	regexp.MustCompile(`\b1[0-9]{9,12}\b`),
	// csrf / nonce / session token fields in HTML or JSON
	regexp.MustCompile(`(?i)("?(?:csrf|_?token|nonce|xsrf|authenticity_token|session(?:_id)?|_state)"?["']?\s*[:=]\s*["'][^"']{8,}["'])`),
	regexp.MustCompile(`(?i)name=["'](csrf[^"']*|_?token|authenticity_token)["']\s+value=["'][^"']+["']`),
	// long hex strings (session ids, etags, digests)
	regexp.MustCompile(`\b[a-f0-9]{16,}\b`),
	// long base64-ish blobs
	regexp.MustCompile(`\b[A-Za-z0-9+/]{24,}={0,2}\b`),
	// UUIDs
	regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`),
	// long digit runs (request ids, ordering numbers)
	regexp.MustCompile(`\b\d{7,}\b`),
}

// Normalize strips volatile content and collapses whitespace so two
// responses of the same page shape compare equal regardless of when
// they were served.
func Normalize(body string) string {
	if body == "" {
		return ""
	}
	for _, re := range volatilePatterns {
		body = re.ReplaceAllString(body, "«v»")
	}
	// collapse all whitespace runs
	body = strings.Join(strings.Fields(body), " ")
	return body
}
