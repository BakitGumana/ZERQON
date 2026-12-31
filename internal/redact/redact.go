package redact

// Redaction as a verified pipeline, not a regex (P4): export profiles
// (client-facing / internal / public), a verification pass that re-scans
// the FINISHED export for credential-shaped strings, tokens, internal
// hostnames and PII, and a refusal to export on a hit unless the operator
// overrides - with the visible diff of what was masked. The report can go
// straight to a client without a manual scrub, and the refusal is the
// guarantee.

import (
	"fmt"
	"regexp"
	"strings"
)

// Profile is an export redaction profile: what the document may still
// carry after masking.
type Profile string

const (
	// ProfileInternal: everything stays. Verification runs in report mode
	// (hits listed, never refused).
	ProfileInternal Profile = "internal"
	// ProfileClient: credentials, tokens and internal infrastructure names
	// are masked. Client-facing engagement deliverable.
	ProfileClient Profile = "client"
	// ProfilePublic: everything identifying is masked - tokens,
	// credentials, hostnames, IPs, emails. Writeup-grade.
	ProfilePublic Profile = "public"
)

// ParseProfile resolves the CLI string; empty defaults to internal.
func ParseProfile(s string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "internal":
		return ProfileInternal, nil
	case "client":
		return ProfileClient, nil
	case "public":
		return ProfilePublic, nil
	}
	return "", fmt.Errorf("redact: unknown profile %q (internal|client|public)", s)
}

// Hit is one verification finding in a finished export.
type Hit struct {
	Rule  string `json:"rule"`
	Snipp string `json:"snippet"` // the matched text, bounded
	Line  int    `json:"line"`
}

func (h Hit) String() string {
	return fmt.Sprintf("line %d: [%s] %s", h.Line, h.Rule, h.Snipp)
}

// snip bounds a match for display without leaking the full value.
func snip(s string) string {
	if len(s) <= 24 {
		return s
	}
	return s[:21] + "..."
}

type rule struct {
	name string
	re   *regexp.Regexp
	// profiles lists the profiles the rule ENFORCES (scan + refuse).
	profiles []Profile
}

// rules: credential-shaped strings, session tokens, PII. Compiled once.
var rules = []rule{
	{
		name:     "bearer-token",
		re:       regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-_.]{20,}`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "aws-access-key",
		re:       regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "private-key-block",
		re:       regexp.MustCompile(`(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----)|(-----END [A-Z ]*PRIVATE KEY-----)`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "password-assignment",
		re:       regexp.MustCompile(`(?i)(password|passwd|pwd|db_password|app_key|api_key|secret)["']?\s*[:=]\s*["']?[^\s"'<>]{6,}`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "jwt",
		re:       regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "email",
		re:       regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
		profiles: []Profile{ProfilePublic},
	},
	{
		name:     "internal-hostname",
		re:       regexp.MustCompile(`(?i)\b([a-z0-9-]+\.)+(local|lan|internal|corp|intra)\b`),
		profiles: []Profile{ProfileClient, ProfilePublic},
	},
	{
		name:     "private-ip",
		re:       regexp.MustCompile(`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`),
		profiles: []Profile{ProfilePublic},
	},
}

// enforceable reports whether the rule fires for the profile.
func (r rule) enforceable(p Profile) bool {
	for _, ep := range r.profiles {
		if ep == p {
			return true
		}
	}
	return false
}

// Verify re-scans a FINISHED export and returns the hits for the profile.
// Internal is report mode: EVERY rule lists (the operator ships it), never
// refuses - the report mode is the audit trail of what a stricter profile
// would have masked.
func Verify(document string, profile Profile) []Hit {
	var hits []Hit
	for li, line := range strings.Split(document, "\n") {
		for _, r := range rules {
			if profile != ProfileInternal && !r.enforceable(profile) {
				continue
			}
			for _, m := range r.re.FindAllString(line, -1) {
				if strings.Contains(m, maskMarker) {
					continue // the pipeline's own output is not a leak
				}
				hits = append(hits, Hit{Rule: r.name, Snipp: snip(m), Line: li + 1})
				break // one hit per rule and line
			}
		}
	}
	return hits
}

// credentialRules are the rules whose match is itself a secret, as opposed
// to identifying data (emails, hostnames, addresses).
var credentialRules = map[string]bool{
	"bearer-token": true, "aws-access-key": true, "private-key-block": true,
	"password-assignment": true, "jwt": true,
}

var privateKeyHeader = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)

// Secrets reports credential-shaped strings in a document. Hits carry the
// rule and line only, never the matched text, so they are safe to print.
func Secrets(document string) []Hit {
	var hits []Hit
	for li, line := range strings.Split(document, "\n") {
		if privateKeyHeader.MatchString(line) {
			hits = append(hits, Hit{Rule: "private-key-block", Line: li + 1})
			continue
		}
		for _, r := range rules {
			if !credentialRules[r.name] {
				continue
			}
			for _, m := range r.re.FindAllString(line, -1) {
				if !strings.Contains(m, maskMarker) {
					hits = append(hits, Hit{Rule: r.name, Line: li + 1})
					break
				}
			}
		}
	}
	return hits
}

// maskMarker is the pipeline's replacement token: Verify never reports it
// as a hit (a mask re-triggering its own rule would loop the pipeline
// against itself).
const maskMarker = "[REDACTED"

// Mask applies the profile's masking to the document (the visible diff the
// refusal shows). Client masks credentials/tokens but keeps hostnames;
// public masks hostnames, IPs and emails too.
func Mask(document string, profile Profile) string {
	if profile == ProfileInternal {
		return document
	}
	out := document
	for _, r := range rules {
		if !r.enforceable(profile) {
			continue
		}
		out = r.re.ReplaceAllStringFunc(out, func(m string) string {
			if r.name == "email" || r.name == "internal-hostname" || r.name == "private-ip" {
				return maskMarker + "-" + strings.ToUpper(strings.ReplaceAll(r.name, "-", "_")) + "]"
			}
			// Credential-shaped values keep their shape prefix so the
			// reader sees WHAT was there: "Bearer [REDACTED]".
			if i := strings.Index(m, " "); i > 0 {
				return m[:i+1] + maskMarker + "]"
			}
			return maskMarker + "]"
		})
	}
	return out
}

// Outcome is the verification result for an export.
type Outcome struct {
	Profile Profile
	Hits    []Hit
	Refused bool
}

// Check verifies the export under the profile: hits refuse unless the
// profile is internal (report-only mode).
func Check(document string, profile Profile) Outcome {
	hits := Verify(document, profile)
	return Outcome{Profile: profile, Hits: hits, Refused: len(hits) > 0 && profile != ProfileInternal}
}

// Apply is the verified pipeline in one call: mask, then verify the
// masked document. A hit after masking is a pipeline BUG (the refusal
// fires) - that invariant is what makes the export trustworthy.
func Apply(document string, profile Profile) (masked string, outcome Outcome) {
	if profile == ProfileInternal {
		return document, Check(document, profile)
	}
	masked = Mask(document, profile)
	outcome = Check(masked, profile)
	outcome.Refused = len(outcome.Hits) > 0 // masked-then-hitting = bug: refuse
	return masked, outcome
}
