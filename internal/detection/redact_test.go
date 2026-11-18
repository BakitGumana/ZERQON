package detection

// PII redaction tests (Session 6, audit item 7): exported evidence must
// not carry scraped personal data.

import (
	"strings"
	"testing"
)

func TestRedactPIIEmail(t *testing.T) {
	in := `contact j.smith@students.acme.edu or admin@acme.edu for records`
	out := RedactPII(in)
	if strings.Contains(out, "j.smith@") || strings.Contains(out, "admin@") {
		t.Errorf("mailbox leaked: %s", out)
	}
	if !strings.Contains(out, "j***@students.acme.edu") || !strings.Contains(out, "a***@acme.edu") {
		t.Errorf("mask lost the domain shape: %s", out)
	}
	// idempotent: masking twice changes nothing
	if again := RedactPII(out); again != out {
		t.Errorf("not idempotent: %s -> %s", out, again)
	}
}

func TestRedactPIIPhone(t *testing.T) {
	cases := map[string]string{
		"call 555-867-5309 now":   "[phone withheld]",
		"call (555) 867-5309 now": "[phone withheld]",
		"intl +44 20 7946 0958 x": "[phone withheld]",
		"compact +15558675309 is": "[phone withheld]",
	}
	for in, want := range cases {
		out := RedactPII(in)
		if !strings.Contains(out, want) {
			t.Errorf("%q -> %q, want %q", in, out, want)
		}
		if strings.Contains(out, "555-867-5309") || strings.Contains(out, "7946 0958") || strings.Contains(out, "15558675309") {
			t.Errorf("phone digits leaked in %q", out)
		}
	}
}

func TestRedactPIINationalIDAndCard(t *testing.T) {
	out := RedactPII(`SSN 123-45-6789, card 4111 1111 1111 1111 on file`)
	if strings.Contains(out, "123-45-6789") {
		t.Errorf("national ID leaked: %s", out)
	}
	if !strings.Contains(out, "***-**-****") {
		t.Errorf("national ID mask missing: %s", out)
	}
	if strings.Contains(out, "4111 1111 1111 1111") {
		t.Errorf("card number leaked: %s", out)
	}
}

func TestRedactPIISafeContentUnchanged(t *testing.T) {
	// scanner evidence must not be mangled: URLs, payloads, status codes,
	// dates, hex hashes and the canary string all survive untouched.
	in := "GET /users?id=1 HTTP/1.1 - 200 OK, 312 bytes, rmw-canary, hash 0xDEADBEEF, 2026-11-18, cursor 000042"
	if out := RedactPII(in); out != in {
		t.Errorf("safe content mangled:\n got %q\nwant %q", out, in)
	}
}

func TestRedactPIIEmptyAndContainsPII(t *testing.T) {
	if RedactPII("") != "" {
		t.Error("empty in should be empty out")
	}
	if !ContainsPII("email me at a@b.co") {
		t.Error("ContainsPII missed an email")
	}
	if ContainsPII("plain evidence, nothing personal") {
		t.Error("ContainsPII false positive")
	}
}
