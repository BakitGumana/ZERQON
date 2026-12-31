package redact

// P4 tests: the verified export pipeline - mask then re-verify, and the
// invariant that a masked document hitting the verification is a pipeline
// bug that refuses the export.

import (
	"strings"
	"testing"
)

const dirtyDoc = `## Findings

The admin panel at http://db01.corp.local/ accepts login with
password: Sup3rS3cret!
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234567
Contact: eng-lead@client.example
Internal range probed: 10.0.4.15 and 192.168.3.20
AWS key found in /config.js: AKIAIOSFODNN7EXAMPLE
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA7
-----END RSA PRIVATE KEY-----
`

func TestInternalProfileListsButNeverRefuses(t *testing.T) {
	outcome := Check(dirtyDoc, ProfileInternal)
	if outcome.Refused {
		t.Fatal("internal is report-only mode: it lists, never refuses")
	}
	if len(outcome.Hits) == 0 {
		t.Fatal("internal should still LIST the credential-shaped lines")
	}
}

func TestClientProfileRefusesOnCredentials(t *testing.T) {
	outcome := Check(dirtyDoc, ProfileClient)
	if !outcome.Refused {
		t.Fatal("client-facing export with credentials must be refused")
	}
	rules := map[string]bool{}
	for _, h := range outcome.Hits {
		rules[h.Rule] = true
	}
	for _, want := range []string{"bearer-token", "password-assignment", "jwt", "private-key-block", "internal-hostname"} {
		if !rules[want] {
			t.Fatalf("client verification missed %s: %v", want, rules)
		}
	}
	// Private IPs are public-profile-only: client keeps them.
	if rules["private-ip"] {
		t.Fatal("private-ip must not fire on the client profile")
	}
}

func TestPublicProfileMasksEverythingIdentifying(t *testing.T) {
	masked, outcome := Apply(dirtyDoc, ProfilePublic)
	if outcome.Refused {
		t.Fatalf("the masked document must pass verification:\n%s\nhits: %v", masked, outcome.Hits)
	}
	for _, leaked := range []string{
		"Sup3rS3cret!", "eyJhbGciOiJIUzI1NiJ9", "AKIAIOSFODNN7EXAMPLE",
		"eng-lead@client.example", "db01.corp.local", "10.0.4.15", "192.168.3.20",
		"BEGIN RSA PRIVATE KEY",
	} {
		if strings.Contains(masked, leaked) {
			t.Fatalf("public export leaked %q:\n%s", leaked, masked)
		}
	}
	if !strings.Contains(masked, "[REDACTED") {
		t.Fatal("the mask should be visible, not silent")
	}
}

func TestClientMaskedDocumentPassesVerification(t *testing.T) {
	masked, outcome := Apply(dirtyDoc, ProfileClient)
	if outcome.Refused {
		t.Fatalf("the masked client document must pass verification: %v", outcome.Hits)
	}
	for _, leaked := range []string{"Sup3rS3cret!", "eyJhbGciOiJIUzI1NiJ9", "MIIEpAIBAAKCAQEA7"} {
		if strings.Contains(masked, leaked) {
			t.Fatalf("client export leaked %q:\n%s", leaked, masked)
		}
	}
	// Client masks internal infrastructure names too (the audit's rule:
	// client-facing masks credentials, tokens AND internal infrastructure);
	// private IPs stay (they are the engagement's own scope facts).
	if !strings.Contains(masked, "[REDACTED-INTERNAL_HOSTNAME]") {
		t.Fatal("client profile masks internal hostnames")
	}
}

func TestParseProfile(t *testing.T) {
	if p, _ := ParseProfile(""); p != ProfileInternal {
		t.Fatal("empty defaults to internal")
	}
	if _, err := ParseProfile("nonsense"); err == nil {
		t.Fatal("unknown profile refused")
	}
}

func TestOrdinaryWordsAreNotHostnames(t *testing.T) {
	const doc = "500 Internal Server Error on the local network"
	if got := Mask(doc, ProfileClient); got != doc {
		t.Fatalf("ordinary words were masked: %q", got)
	}
}

func TestVerifySeesPastAMaskedMatch(t *testing.T) {
	if len(Verify("password=[REDACTED] password=hunter2secret", ProfileClient)) != 1 {
		t.Fatal("a mask earlier on the line must not hide a second secret")
	}
}
