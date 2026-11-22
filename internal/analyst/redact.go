package analyst

// Evidence redaction before inference (design §10). Evidence already went
// through the engine's preview caps, but the analyst re-applies defense in
// depth: secret header shapes, bearer/JWT tokens, and the detection
// package's PII masks. On by default (cfg.redact).

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/IloveSinigang666/zerqon/internal/detection"
)

var (
	// Cookie/Authorization/API-key header lines and assignments.
	reSecretLine = regexp.MustCompile(`(?im)^((?:authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|auth[-_]?token|private[-_]?key|client[-_]?secret|session[-_]?id)[ \t]*[:=][ \t]*)\S.*$`)
	reSecretKV   = regexp.MustCompile(`(?i)\b((?:password|passwd|secret|token|api[_-]?key|access[_-]?token)["']?[ \t]*[:=][ \t]*["']?)[A-Za-z0-9_\-./+=]{8,}`)
	reBearer     = regexp.MustCompile(`(?i)\bbearer[ \t]+[A-Za-z0-9_\-./=]{8,}`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`)
)

// RedactText masks credential and PII shapes in free text. Idempotent.
func RedactText(s string) string {
	if s == "" {
		return s
	}
	s = reSecretLine.ReplaceAllString(s, "$1[redacted]")
	s = reSecretKV.ReplaceAllString(s, "$1[redacted]")
	s = reBearer.ReplaceAllString(s, "Bearer [redacted]")
	s = reJWT.ReplaceAllString(s, "[token redacted]")
	return detection.RedactPII(s)
}

// truncate cuts s to at most n bytes without splitting a rune, appending an
// ellipsis marker when it cut (the marker counts toward the budget).
func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	const mark = "…"
	cut := s
	if n > len(mark) {
		cut = s[:n-len(mark)]
	}
	// back off to a rune boundary so JSON encoding never sees a torn rune
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimRight(cut, " \t\r\n") + mark
}
