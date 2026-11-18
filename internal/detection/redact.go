package detection

// PII redaction (Session 6, audit item 7): the console and reports are
// for authorized attackers, not data harvesters. When evidence happens
// to contain scraped personal data — an email in a JSON response, a
// phone number in an admin record — that data must NOT flow into any
// exported artifact. Redaction is applied when reports are built: the
// raw bytes stay only in the local SQLite store, and the console
// reveals a full value only on an explicit per-instance click.

import "regexp"
import "strings"

var (
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	// North-American and international phone shapes: 555-867-5309,
	// (555) 867-5309, +1 555 867 5309, +44 20 7946 0958.
	rePhoneNA    = regexp.MustCompile(`\(\d{3}\)\s?\d{3}[-.]\d{4}\b`)
	rePhoneDash  = regexp.MustCompile(`\b\d{3}[-.]\d{3}[-.]\d{4}\b`)
	rePhoneIntl  = regexp.MustCompile(`\+\d{1,3}[\s.\-]\d{2,4}[\s.\-]\d{3,4}[\s.\-]\d{3,4}\b`)
	rePhoneDigit = regexp.MustCompile(`\+\d{1,3}\d{7,12}\b`)
	// US social-security shape; other national IDs are frequently the
	// same 3-2-4 grouping, so this covers the common family.
	reNationalID = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	// 13-19 digit card numbers with optional separators (Luhn is NOT
	// verified — false positives mask a few long order numbers, which
	// is the safe direction).
	reCard = regexp.MustCompile(`\b(?:\d{4}[\s-]?){3}\d{1,4}\b`)
)

// maskedEmail keeps the domain (often the target's own scope, which the
// report already contains) but hides the mailbox: j.smith@acme.com ->
// j***@acme.com.
func maskedEmail(s string) string {
	at := strings.IndexByte(s, '@')
	if at <= 0 {
		return "[email withheld]"
	}
	return s[:1] + "***" + s[at:]
}

// piiCounts tallies what a redaction pass removed, so callers can
// surface "N personal-data values withheld" honesty lines.
func piiCounts(s string) map[string]int {
	counts := map[string]int{}
	counts["email"] += len(reEmail.FindAllString(s, -1))
	counts["phone"] += len(rePhoneNA.FindAllString(s, -1))
	counts["phone"] += len(rePhoneDash.FindAllString(s, -1))
	counts["phone"] += len(rePhoneIntl.FindAllString(s, -1))
	counts["phone"] += len(rePhoneDigit.FindAllString(s, -1))
	counts["national-id"] += len(reNationalID.FindAllString(s, -1))
	counts["card"] += len(reCard.FindAllString(s, -1))
	return counts
}

// ContainsPII reports whether any redaction pattern matches — used by
// the evidence pipeline to flag "contains personal data" before display.
func ContainsPII(s string) bool {
	for _, n := range piiCounts(s) {
		if n > 0 {
			return true
		}
	}
	return false
}

// RedactPII masks emails, phone numbers, national IDs and card numbers
// in free text. Idempotent on already-masked output.
func RedactPII(s string) string {
	if s == "" {
		return s
	}
	s = reEmail.ReplaceAllStringFunc(s, maskedEmail)
	s = rePhoneNA.ReplaceAllString(s, "[phone withheld]")
	s = rePhoneDash.ReplaceAllString(s, "[phone withheld]")
	s = rePhoneIntl.ReplaceAllString(s, "[phone withheld]")
	s = rePhoneDigit.ReplaceAllString(s, "[phone withheld]")
	s = reNationalID.ReplaceAllString(s, "***-**-****")
	s = reCard.ReplaceAllString(s, "[card withheld]")
	return s
}
