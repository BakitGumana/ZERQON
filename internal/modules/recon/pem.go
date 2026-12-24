package recon

// Private-key evidence validation.
//
// The old rule was a bare regex over `-----BEGIN ... PRIVATE KEY-----` at
// Critical severity: any bundle containing the marker - a JOSE-style format
// check, a docs example, a regex literal - became a "Critical private key
// exposure, confidence 0.95". This file replaces that with evidence-based
// classification:
//
//	header alone / inside a validator, regex or docs string → suppressed
//	placeholder or environment reference instead of material → suppressed
//	base64-ish body that fails local parsing → informational (incomplete)
//	structurally valid key (PKCS#8/PKCS#1/SEC1/OpenSSH)   → high
//
// Everything here is LOCAL: keys are never decrypted, never transmitted, and
// never echoed - findings carry a non-reversible fingerprint instead.

import (
	"crypto/dsa" //nolint:staticcheck // PKCS#8 can still carry DSA keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// pemHeaderRe matches the BEGIN label of any private key block, including
// typed (RSA/EC/DSA/OPENSSH/ENCRYPTED) and PGP variants.
var pemHeaderRe = regexp.MustCompile(`-----BEGIN ((?:[A-Z0-9]{1,9} )*)PRIVATE KEY(?: BLOCK)?-----`)

// pemBodyRe is the base64 alphabet a real key body uses (whitespace removed).
var pemBodyRe = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// pemMaxBody bounds how far past a header we search for the END marker and
// how much body we accept (a real key is at most a few KB).
const pemMaxBody = 16 * 1024

// pemHit is one classified private-key marker.
type pemHit struct {
	Label       string // full BEGIN label, e.g. "RSA PRIVATE KEY"
	KeyType     string // rsa | ecdsa | ed25519 | dsa | unknown (parsed type)
	Material    bool   // plausible base64 body present - a bare header is not evidence
	Valid       bool   // decoded and parsed by a local crypto parser
	Encrypted   bool   // key material present but passphrase-protected
	Placeholder bool   // template/docs/env reference - never a real key
	Fingerprint string // sha256 of the DER body, 12 hex chars (non-reversible)
}

// inspectPrivateKeys classifies every private-key marker in body. It never
// returns a hit for a header alone: markers without plausible material are
// format-validator/library noise and are simply absent from the result.
func inspectPrivateKeys(body string) []pemHit {
	var out []pemHit
	seen := map[string]bool{}
	for _, loc := range pemHeaderRe.FindAllStringSubmatchIndex(body, -1) {
		header := body[loc[0]:loc[1]] // full BEGIN marker (loc[2] is group 1)
		label := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(header, "-----BEGIN "), "-----"))
		endLabel := "-----END " + label + "-----"

		// the segment after the header; bounded so a bundle can't make us
		// scan its whole body for a matching END that never comes
		segStart := loc[1]
		segEnd := min(segStart+pemMaxBody, len(body))
		seg := body[segStart:segEnd]
		if end := strings.Index(seg, endLabel); end >= 0 {
			seg = seg[:end]
		}

		hit := classifyPEMSegment(label, seg)
		// one hit per distinct key per body: repeated includes of the same
		// bundle must not fan out into duplicate findings
		if seen[hit.Fingerprint+hit.Label+seg] {
			continue
		}
		seen[hit.Fingerprint+hit.Label+seg] = true
		out = append(out, hit)
	}
	return out
}

// classifyPEMSegment turns the text between BEGIN and END into a verdict.
func classifyPEMSegment(label, seg string) pemHit {
	hit := pemHit{Label: label}

	decoded := decodeJSStringEscapes(seg, 2)   // minified JS / JSON sourcesContent
	decoded = strings.Trim(decoded, " \t\"'`") // string-literal delimiters

	// split PEM block headers (Proc-Type / DEK-Info on encrypted keys) from
	// the base64 body; the headers must ride along into the rebuilt block or
	// pem.Decode cannot see the encryption marker
	var bodyLines, pemHeaders []string
	for _, ln := range strings.Split(decoded, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if i := strings.Index(ln, ":"); i > 0 && !strings.ContainsAny(ln[:i], " /+=\\") {
			pemHeaders = append(pemHeaders, ln)
			continue
		}
		bodyLines = append(bodyLines, ln)
	}
	b64 := strings.Join(bodyLines, "")

	if b64 == "" {
		return hit // header alone: validator/library marker → not evidence
	}
	if looksLikeKeyPlaceholder(b64) {
		hit.Placeholder = true
		return hit
	}
	if len(b64) < 8 {
		// 4..7 chars can still be the head of a truncated real key ("MIIB…"
		// is the classic DER SEQUENCE prefix); anything else after the
		// header is prose/validator text → not private-key evidence
		if !shortBodyLooksLikeDER(b64) || !pemBodyRe.MatchString(b64) {
			return hit
		}
	} else if !pemBodyRe.MatchString(b64) {
		return hit
	}
	hit.Material = true

	// rebuild a canonical PEM block and let the standard library do the
	// strict base64/DER work
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\n")
	for _, h := range pemHeaders {
		b.WriteString(h + "\n")
	}
	b.WriteString(wrapBase64(b64, 64) + "\n-----END " + label + "-----")
	block, _ := pem.Decode([]byte(b.String()))
	if block == nil {
		return hit // decodes as base64 but not as PEM/DER → incomplete
	}
	hit.Fingerprint = pemFingerprint(block.Bytes)
	if strings.Contains(label, "ENCRYPTED") ||
		strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") {
		hit.Encrypted = true
		hit.Valid = true // real material; parsing needs the passphrase
		return hit
	}
	if typ, encrypted, err := parseKeyDER(block); err == nil {
		hit.Valid = true
		hit.KeyType = typ
	} else if encrypted {
		// structure is real (OpenSSH-encrypted): material, just locked
		hit.Encrypted = true
		hit.Valid = true
	}
	return hit
}

// parseKeyDER parses the DER body with the standard crypto parsers and names
// the key type. Every parse is local; nothing leaves the process.
func parseKeyDER(block *pem.Block) (typ string, encrypted bool, err error) {
	if strings.Contains(block.Type, "OPENSSH") {
		key, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
		if err != nil {
			var missing *ssh.PassphraseMissingError
			if errors.As(err, &missing) {
				return "", true, errPassphraseNeeded
			}
			return "", false, err
		}
		return keyTypeName(key), false, nil
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return keyTypeName(k), false, nil
		}
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return keyTypeName(k), false, nil
		}
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return keyTypeName(k), false, nil
	}
	// last resort: the ssh parser also understands PKCS#1/SEC1/PKCS#8 shapes
	key, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return "", true, errPassphraseNeeded
		}
		return "", false, err
	}
	return keyTypeName(key), false, nil
}

// keyTypeName names the parsed key algorithm for titles and evidence.
func keyTypeName(k any) string {
	switch k.(type) {
	case *rsa.PrivateKey:
		return "rsa"
	case *ecdsa.PrivateKey:
		return "ecdsa"
	case ed25519.PrivateKey:
		return "ed25519"
	case *ed25519.PrivateKey: // ssh.ParseRawPrivateKey returns the pointer type
		return "ed25519"
	case *dsa.PrivateKey:
		return "dsa"
	default:
		return "unknown"
	}
}

// errPassphraseNeeded marks encrypted material whose structure is real but
// which cannot be parsed without the passphrase.
var errPassphraseNeeded = errors.New("recon: key is passphrase-protected")

// looksLikeKeyPlaceholder detects template/docs/env-reference bodies.
func looksLikeKeyPlaceholder(b64 string) bool {
	lower := strings.ToLower(b64)
	for _, marker := range []string{
		"<", ">", "...", "${", "{{", "%s", "%d",
		"redacted", "example", "your_", "your-", "placeholder",
		"xxxxx", "process.env", "import.meta", "os.getenv", "getenv",
		"insert ", "paste ", "todo",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// decodeJSStringEscapes unescapes \n \r \t \\ \/ \uXXXX sequences, passes
// times (minified bundles escape once, JSON sourcesContent twice).
func decodeJSStringEscapes(s string, passes int) string {
	for i := 0; i < passes; i++ {
		if !strings.ContainsRune(s, '\\') {
			return s
		}
		var b strings.Builder
		b.Grow(len(s))
		for j := 0; j < len(s); j++ {
			if s[j] != '\\' || j+1 >= len(s) {
				b.WriteByte(s[j])
				continue
			}
			switch s[j+1] {
			case 'n':
				b.WriteByte('\n')
				j++
			case 'r':
				b.WriteByte('\r')
				j++
			case 't':
				b.WriteByte('\t')
				j++
			case '/':
				b.WriteByte('/')
				j++
			case '\\':
				b.WriteByte('\\')
				j++
			case 'u':
				if j+6 <= len(s) {
					if r, ok := parseHex4(s[j+2 : j+6]); ok {
						b.WriteRune(r)
						j += 5
						continue
					}
				}
				b.WriteByte(s[j])
			default:
				b.WriteByte(s[j])
			}
		}
		s = b.String()
	}
	return s
}

// shortBodyLooksLikeDER accepts a 4..7 char body only when it decodes to a
// DER SEQUENCE (0x30) prefix - the start of a truncated real key, not docs
// prose after a header.
func shortBodyLooksLikeDER(b64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return false
		}
	}
	return len(raw) > 0 && raw[0] == 0x30
}

func parseHex4(s string) (rune, bool) {
	var v rune
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

func wrapBase64(s string, width int) string {
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		if i > 0 {
			b.WriteByte('\n')
		}
		end := min(i+width, len(s))
		b.WriteString(s[i:end])
	}
	return b.String()
}

func pemFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])[:12]
}
