package report

// PII redaction in exports (Session 6, audit item 7): evidence copied
// from responses may contain scraped personal data — Build must redact
// it before ANY renderer (md/html/json/sarif/bounty) composes output.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestBuildRedactsPIIInEvidence(t *testing.T) {
	st := seed(t)
	if err := st.AddFinding(&core.Finding{
		ID: "pii-1", ScanID: "scan-1", Title: "Admin records readable", Severity: core.SevHigh,
		Verdict: core.VerdictVulnerable, Confidence: 0.9, Module: "idor",
		Fingerprint: "pii-1", Description: "Admin endpoint returns user records without authorization.",
		Evidence: []core.Evidence{
			{Kind: "response", Content: `{"email":"j.smith@students.acme.edu","phone":"555-867-5309","ssn":"123-45-6789"}`},
			{Kind: "request", Content: "GET /admin/users/1 HTTP/1.1"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	var ev string
	for _, f := range d.Findings {
		if f.ID == "pii-1" {
			ev = f.EvidenceRows[0].Content
		}
	}
	for _, leak := range []string{"j.smith@", "555-867-5309", "123-45-6789"} {
		if strings.Contains(ev, leak) {
			t.Errorf("PII leaked into report data: %q", ev)
		}
	}
	if !strings.Contains(ev, "j***@students.acme.edu") || !strings.Contains(ev, "***-**-****") {
		t.Errorf("masks missing: %q", ev)
	}

	// the request evidence (scanner's own traffic) is untouched
	for _, f := range d.Findings {
		if f.ID == "pii-1" && !strings.Contains(f.EvidenceRows[1].Content, "GET /admin/users/1 HTTP/1.1") {
			t.Errorf("safe request evidence mangled: %q", f.EvidenceRows[1].Content)
		}
	}

	// the JSON export — a raw dump of Data — is redacted too
	for _, f := range d.Findings {
		if f.ID == "pii-1" {
			b, _ := json.Marshal(f.EvidenceRows)
			if strings.Contains(string(b), "555-867-5309") {
				t.Errorf("PII leaked into JSON export")
			}
		}
	}
}
