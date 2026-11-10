package core

import (
	"strings"
)

// Payload encoding techniques (--payload-encoding). Applied to probe
// payloads before they are sent, and escalated automatically by --waf-adapt
// when a WAF blocks plain payloads.

const (
	EncNone      = ""
	EncURL       = "url"
	EncDoubleURL = "double_url"
	EncCase      = "case"
	EncComments  = "comments"
	EncUnicode   = "unicode"
	EncHex       = "hex"
	EncAll       = "all"
)

// encoding ladder + state

// EncodingLevels is the escalation ladder used by waf-adapt: each level is
// more aggressive than the previous.
var EncodingLevels = []string{EncNone, EncURL, EncCase, EncComments, EncUnicode}

// EncodeAllList is the cycle used when payload-encoding=all.
var EncodeAllList = []string{EncURL, EncDoubleURL, EncCase, EncComments, EncUnicode, EncHex}

// EncodingForLevel maps a ladder index (from ScanShared) to an encoding.
func EncodingForLevel(i int) string {
	if i <= 0 {
		return EncNone
	}
	if i >= len(EncodingLevels) {
		i = len(EncodingLevels) - 1
	}
	return EncodingLevels[i]
}

// ValidEncoding reports whether name is a known encoding.
func ValidEncoding(name string) bool {
	switch name {
	case EncNone, EncURL, EncDoubleURL, EncCase, EncComments, EncUnicode, EncHex, EncAll:
		return true
	}
	return false
}

// SQL keywords get case/comment treatment; the rest is left as-is.
var keywordReplacer = strings.NewReplacer(
	"SELECT", "SeLeCt", "UNION", "UnIoN", "OR", "oR", "AND", "aNd",
	"INSERT", "InSeRt", "DROP", "DrOp", "SLEEP", "SleeP", "UPDATE", "UpDaTe",
)

// EncodePayload applies one encoding technique to a payload value.
func EncodePayload(s, mode string) string {
	switch mode {
	case EncURL:
		return urlEncode(s)
	case EncDoubleURL:
		return urlEncode(urlEncode(s))
	case EncCase:
		return keywordReplacer.Replace(s)
	case EncComments:
		return commentSplit(s)
	case EncUnicode:
		return unicodeEncode(s)
	case EncHex:
		return hexEncode(s)
	default:
		return s
	}
}

// urlEncode percent-encodes the unsafe characters that matter in URLs.
func urlEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			b.WriteString("%27")
		} else if ch == '"' {
			b.WriteString("%22")
		} else if ch == ' ' {
			b.WriteString("%20")
		} else if ch == '<' {
			b.WriteString("%3C")
		} else if ch == '>' {
			b.WriteString("%3E")
		} else if ch == '#' {
			b.WriteString("%23")
		} else if ch == '&' {
			b.WriteString("%26")
		} else if ch == '+' {
			b.WriteString("%2B")
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// commentSplit inserts SQL inline comments between keyword letters, a
// classic filter-evasion shape: SELECT → SEL/**/ECT.
func commentSplit(s string) string {
	upper := strings.ToUpper(s)
	for _, kw := range []string{"SELECT", "UNION", "OR", "AND", "SLEEP", "INSERT", "UPDATE", "DROP"} {
		if idx := strings.Index(upper, kw); idx >= 0 && len(kw) > 3 {
			mid := idx + len(kw)/2
			return s[:mid] + "/**/" + s[mid:]
		}
	}
	return s
}

// unicodeEncode emits %u00XX escapes for special characters.
func unicodeEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		alnum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !alnum {
			b.WriteString(fmtU4(ch))
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func fmtU4(ch byte) string {
	const hexdigits = "0123456789ABCDEF"
	return "%u00" + string(hexdigits[ch>>4&0xf]) + string(hexdigits[ch&0xf])
}

// hexEncode emits 0x-prefixed hex for digit-ish payloads, else percent-hex.
func hexEncode(s string) string {
	var b strings.Builder
	b.WriteString("0x")
	for i := 0; i < len(s); i++ {
		const hexdigits = "0123456789ABCDEF"
		b.WriteString(string(hexdigits[s[i]>>4&0xf]))
		b.WriteString(string(hexdigits[s[i]&0xf]))
	}
	return b.String()
}
