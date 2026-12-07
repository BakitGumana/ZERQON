package recon

// Synthetic, locally-generated fixtures only: no third-party content is ever
// fetched for these tests. Keys are generated in-process with crypto/rand.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func rsaPEM(t *testing.T, typ string, marshal func(*rsa.PrivateKey) ([]byte, error)) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// marshalPKCS8 adapts x509.MarshalPKCS8PrivateKey's any-typed signature.
func marshalPKCS8(k *rsa.PrivateKey) ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k) }

func TestInspectPrivateKeysValidPKCS8(t *testing.T) {
	pemText := rsaPEM(t, "PRIVATE KEY", marshalPKCS8)
	hits := inspectPrivateKeys(pemText)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "rsa" || hits[0].Encrypted {
		t.Fatalf("expected one valid rsa hit, got %+v", hits)
	}
	if hits[0].Fingerprint == "" {
		t.Fatal("fingerprint missing")
	}
}

func TestInspectPrivateKeysValidPKCS1(t *testing.T) {
	pemText := rsaPEM(t, "RSA PRIVATE KEY", func(k *rsa.PrivateKey) ([]byte, error) { return x509.MarshalPKCS1PrivateKey(k), nil })
	hits := inspectPrivateKeys(pemText)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "rsa" {
		t.Fatalf("expected one valid rsa hit, got %+v", hits)
	}
}

func TestInspectPrivateKeysValidEC(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	hits := inspectPrivateKeys(pemText)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "ecdsa" {
		t.Fatalf("expected one valid ecdsa hit, got %+v", hits)
	}
}

func TestInspectPrivateKeysValidOpenSSH(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))
	hits := inspectPrivateKeys(pemText)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "ed25519" {
		t.Fatalf("expected one valid ed25519 hit, got %+v", hits)
	}
}

func TestInspectPrivateKeysJOSEStyleValidatorSuppressed(t *testing.T) {
	// the exact shape that produced the false positive: a crypto library
	// checking PEM format Ã¢â‚¬â€ markers but no material
	body := `const PEM="-----BEGIN PRIVATE KEY-----";` +
		`function importPKCS8(k){if(!k.startsWith(PEM))throw new TypeError("invalid key");}` +
		`function exportPKCS8(k){return PEM+k;}`
	hits := inspectPrivateKeys(body)
	for _, h := range hits {
		if h.Material || h.Valid {
			t.Fatalf("validator marker must not classify as material: %+v", h)
		}
	}
}

func TestInspectPrivateKeysHeaderOnlySuppressed(t *testing.T) {
	for _, body := range []string{
		`{"note":"-----BEGIN PRIVATE KEY-----"}`,
		`const re=/-----BEGIN PRIVATE KEY-----/;`,
		`docs: use -----BEGIN RSA PRIVATE KEY----- blocks`,
		"-----BEGIN PRIVATE KEY-----",
	} {
		hits := inspectPrivateKeys(body)
		for _, h := range hits {
			if h.Material || h.Valid {
				t.Fatalf("header-only %q must be suppressed, got %+v", body, h)
			}
		}
	}
}

func TestInspectPrivateKeysPlaceholderSuppressed(t *testing.T) {
	b64 := strings.Repeat("QUJD", 16) // valid base64 shape, placeholder content
	for _, body := range []string{
		"-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + b64 + "REDACTED\n-----END PRIVATE KEY-----",
	} {
		hits := inspectPrivateKeys(body)
		for _, h := range hits {
			if h.Material || h.Valid {
				t.Fatalf("placeholder %q must be suppressed, got %+v", body, h)
			}
			if !h.Placeholder {
				t.Fatalf("placeholder not flagged: %+v", h)
			}
		}
	}
}

func TestInspectPrivateKeysEnvRefSuppressed(t *testing.T) {
	b64 := strings.Repeat("QUJD", 16)
	body := "-----BEGIN PRIVATE KEY-----\n${process.env.PRIVATE_KEY}\n-----END PRIVATE KEY-----"
	hits := inspectPrivateKeys(body)
	for _, h := range hits {
		if h.Material || h.Valid {
			t.Fatalf("env reference must be suppressed, got %+v", h)
		}
	}
	_ = b64
}

func TestInspectPrivateKeysMalformedIsInformational(t *testing.T) {
	// header + short base64 body + END: structurally incomplete
	body := "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"
	hits := inspectPrivateKeys(body)
	if len(hits) != 1 || !hits[0].Material || hits[0].Valid {
		t.Fatalf("expected one malformed material hit, got %+v", hits)
	}
}

func TestInspectPrivateKeysIncompleteNoEnd(t *testing.T) {
	// header + plausible body but the END marker is missing (truncated page)
	body := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJD", 40)
	hits := inspectPrivateKeys(body)
	for _, h := range hits {
		if h.Valid {
			t.Fatalf("truncated block must not parse: %+v", h)
		}
	}
}

func TestInspectPrivateKeysMinifiedEscapedKey(t *testing.T) {
	pemText := rsaPEM(t, "PRIVATE KEY", marshalPKCS8)
	// a minified bundle embeds the key as one escaped JS string
	escaped := strings.ReplaceAll(pemText, "\n", `\n`)
	body := `var KEY="` + escaped + `";`
	hits := inspectPrivateKeys(body)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "rsa" {
		t.Fatalf("escaped key must parse, got %+v", hits)
	}
}

func TestInspectPrivateKeysJSONDoubleEscapedKey(t *testing.T) {
	pemText := rsaPEM(t, "PRIVATE KEY", marshalPKCS8)
	// a JSON source map holding a JS string holding the key: escaped twice
	double := strings.ReplaceAll(pemText, "\n", `\n`)
	double = strings.ReplaceAll(double, `\n`, `\\n`)
	body := `{"sourcesContent":["var KEY=\"` + double + `\";"]}`
	hits := inspectPrivateKeys(body)
	if len(hits) != 1 || !hits[0].Valid || hits[0].KeyType != "rsa" {
		t.Fatalf("double-escaped key must parse, got %+v", hits)
	}
}

func TestInspectPrivateKeysMultipleKeys(t *testing.T) {
	p1 := rsaPEM(t, "PRIVATE KEY", marshalPKCS8)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(key)
	p2 := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	hits := inspectPrivateKeys(p1 + p2)
	if len(hits) != 2 {
		t.Fatalf("expected two distinct keys, got %+v", hits)
	}
	if hits[0].Fingerprint == hits[1].Fingerprint {
		t.Fatal("distinct keys share a fingerprint")
	}
}

func TestInspectPrivateKeysEncrypted(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), []byte("hunter2"), x509.PEMCipherAES256) //nolint:staticcheck // legacy format still ships in the wild
	if err != nil {
		t.Fatal(err)
	}
	hits := inspectPrivateKeys(string(pem.EncodeToMemory(block)))
	if len(hits) != 1 || !hits[0].Valid || !hits[0].Encrypted {
		t.Fatalf("expected one encrypted hit, got %+v", hits)
	}
}

func TestInspectPrivateKeysNeverEchoesMaterial(t *testing.T) {
	pemText := rsaPEM(t, "PRIVATE KEY", marshalPKCS8)
	// the DER body's middle chunk must never appear in any summary produced
	// by pemEvidenceSummary
	hits := inspectPrivateKeys(pemText)
	if len(hits) != 1 {
		t.Fatal("expected one hit")
	}
	mid := pemText[200:240]
	summary := pemEvidenceSummary(hits[0])
	if strings.Contains(summary, mid) {
		t.Fatal("evidence summary leaks key material")
	}
}
