package scraper

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Redaction for EXPORTS only: the locked decision is "full values visible
// in the UI, masked in exports". The console's page/drawer endpoints serve
// digests untouched; every export path runs the functions below first.
//
// Contexts and comments are scrubbed TOO — a masked value next to its
// unmasked self inside the provenance window is a leak, not redaction.

// MaskEmail keeps the domain (operationally useful) and masks the local
// part: john.doe@acme.com -> jo******@acme.com.
func MaskEmail(v string) string {
	at := strings.LastIndex(v, "@")
	if at <= 0 {
		return "***"
	}
	local, domain := v[:at], v[at:]
	keep := 2
	if len(local) < keep {
		keep = len(local)
	}
	return local[:keep] + strings.Repeat("*", 6) + domain
}

// MaskPhone keeps the last two digits and the country prefix shape:
// +1 (555) 123-4567 -> +******67.
func MaskPhone(v string) string {
	digits := []rune{}
	for _, r := range v {
		if r >= '0' && r <= '9' {
			digits = append(digits, r)
		}
	}
	if len(digits) < 4 {
		return "***"
	}
	prefix := ""
	if strings.HasPrefix(strings.TrimSpace(v), "+") {
		prefix = "+"
	}
	return prefix + strings.Repeat("*", 6) + string(digits[len(digits)-2:])
}

// MaskSecret keeps a short fingerprint: the first 4 chars plus a sha256
// prefix — enough to recognize the same key across runs, useless to reuse.
func MaskSecret(v string) string {
	if len(v) <= 4 {
		return "***"
	}
	sum := sha256.Sum256([]byte(v))
	return v[:4] + "…" + hex.EncodeToString(sum[:8])
}

// scrubPII masks every email/phone shape inside a free-text field
// (contexts, HTML comments).
func scrubPII(s string) string {
	s = emailRe.ReplaceAllStringFunc(s, MaskEmail)
	s = phoneRe.ReplaceAllStringFunc(s, MaskPhone)
	return s
}

// RedactPage masks personal data in a digest (in place): values, their
// context windows, and any comments.
func RedactPage(p *Page) {
	for i := range p.Emails {
		p.Emails[i].Value = MaskEmail(p.Emails[i].Value)
		p.Emails[i].Context = scrubPII(p.Emails[i].Context)
	}
	for i := range p.Phones {
		p.Phones[i].Value = MaskPhone(p.Phones[i].Value)
		p.Phones[i].Context = scrubPII(p.Phones[i].Context)
	}
	for i, c := range p.Comments {
		p.Comments[i] = scrubPII(c)
	}
}

// RedactBundle masks secret values in a bundle record (in place) and
// scrubs the raw secrets out of every context window in the record —
// including literals that merely happen to sit near the key.
func RedactBundle(b *Bundle) {
	raws := make([]string, 0, len(b.Secrets))
	for _, s := range b.Secrets {
		raws = append(raws, s.Value)
	}
	for i := range b.Secrets {
		b.Secrets[i].Value = MaskSecret(b.Secrets[i].Value)
		b.Secrets[i].Context = scrubSecrets(b.Secrets[i].Context, raws)
	}
	for i := range b.Literals {
		b.Literals[i].Context = scrubSecrets(b.Literals[i].Context, raws)
	}
}

func scrubSecrets(s string, raws []string) string {
	for _, raw := range raws {
		if raw != "" {
			s = strings.ReplaceAll(s, raw, MaskSecret(raw))
		}
	}
	return s
}
