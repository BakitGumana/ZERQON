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

// SemanticNormalize normalizes AND replaces the target's measured dynamic
// tokens (per-request nonces, rotating ids the brain saw change between
// two identical fetches) with a placeholder. "Same template, different
// noise" then compares equal; only real data changes affect similarity.
func SemanticNormalize(body string, dynamic []string) string {
	n := Normalize(body)
	if len(dynamic) == 0 {
		return n
	}
	for _, tok := range dynamic {
		if len(tok) >= 4 && strings.Contains(n, tok) {
			n = strings.ReplaceAll(n, tok, "⟦dyn⟧")
		}
	}
	return n
}

// NoiseThresholds adjusts the pipeline's fixed similarity thresholds for
// how noisy the target proved during profiling. A server whose own page
// varies by 25% between two identical fetches cannot judge with a 0.95
// similarity bar — the thresholds slide to stay honest. variance is the
// brain-measured 0..1 body variance; returns (fpSim, reproSim).
func NoiseThresholds(variance float64) (fpSim, reproSim float64) {
	fpSim = 0.95 - variance*0.5
	reproSim = 0.90 - variance*0.5
	if fpSim < 0.60 {
		fpSim = 0.60
	}
	if reproSim < 0.50 {
		reproSim = 0.50
	}
	return fpSim, reproSim
}
