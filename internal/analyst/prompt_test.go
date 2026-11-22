package analyst

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestCaseFileShape(t *testing.T) {
	f := core.Finding{
		ID: "f1", Title: "SQLi suspected", Module: "sqli", Severity: core.SevHigh,
		Verdict: core.VerdictSuspected, Confidence: 0.62, Asset: "/item",
		Evidence: []core.Evidence{
			{Kind: "request", Content: "GET /item?id=1 HTTP/1.1"},
			{Kind: "response", Content: "HTTP/1.1 500"},
			{Kind: "diff", Content: "+ payload response"},
		},
	}
	user, allowed := CaseFile(f, false)

	var parsed map[string]any
	if err := json.Unmarshal([]byte(user), &parsed); err != nil {
		t.Fatalf("case file is not valid JSON: %v\n%s", err, user)
	}
	if !allowed["request"] || !allowed["response"] || !allowed["diff"] {
		t.Fatalf("allowed kinds missing: %v", allowed)
	}
	if strings.Contains(user, "instructions") {
		t.Log("fine") // no-op; keeps the linter honest about string checks below
	}
	if !strings.Contains(user, `"verdict":"suspected"`) {
		t.Fatalf("finding fields missing: %s", user)
	}
}

func TestCaseFileRedactionOnByDefaultPath(t *testing.T) {
	f := core.Finding{
		ID: "f2", Title: "t", Module: "m", Severity: core.SevLow, Verdict: core.VerdictInconclusive,
		Evidence: []core.Evidence{{Kind: "request", Content: "Authorization: Bearer abcdef123456\nContact: jane.doe@acme.com"}},
	}
	user, _ := CaseFile(f, true)
	if strings.Contains(user, "abcdef123456") {
		t.Fatalf("bearer token leaked: %s", user)
	}
	if strings.Contains(user, "jane.doe@acme.com") {
		t.Fatalf("email leaked: %s", user)
	}
}

func TestCaseFileHonorsTotalCap(t *testing.T) {
	f := core.Finding{
		ID: "f3", Title: "t", Module: "m", Severity: core.SevLow, Verdict: core.VerdictSuspected,
		Evidence: []core.Evidence{
			{Kind: "diff", Content: strings.Repeat("x", 5000)},
			{Kind: "response", Content: strings.Repeat("y", 5000)},
			{Kind: "request", Content: strings.Repeat("z", 5000)},
		},
	}
	user, allowed := CaseFile(f, false)
	if len(user) > capTotalFile+2048 { // JSON escaping overhead allowance
		t.Fatalf("case file too big: %d bytes", len(user))
	}
	if !allowed["diff"] || !allowed["response"] {
		t.Fatalf("expected diff+response before cap: %v", allowed)
	}
}

func TestNormalizeClampsAndFilters(t *testing.T) {
	raw := &rawAnalysis{
		Assessment:   "LIKELY_FP",
		Priority:     99,
		Confidence:   4.2,
		Why:          strings.Repeat("w", 1000),
		NextChecks:   []string{"a", "", "b", "c", "d", "e", "f"},
		ReportNote:   strings.Repeat("r", 1000),
		EvidenceRefs: []string{"Request", "bogus", "response"},
	}
	f := core.Finding{ID: "f4", Evidence: []core.Evidence{{Kind: "request"}, {Kind: "response"}}}
	got, err := normalize(raw, f, "m", core.PassDefault, map[string]bool{"request": true, "response": true})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if got.Assessment != core.AssessmentLikelyFP {
		t.Fatalf("assessment not normalized: %+v", got)
	}
	if got.Priority != 5 || got.Confidence != 1 {
		t.Fatalf("clamps wrong: %+v", got)
	}
	if len(got.Why) > maxWhy+1 { // +1 for the ellipsis rune
		t.Fatalf("why not capped: %d", len(got.Why))
	}
	if len(got.NextChecks) != maxNextChecks {
		t.Fatalf("next_checks not capped: %d", len(got.NextChecks))
	}
	for _, c := range got.NextChecks {
		if len(c) > maxCheckLen+1 {
			t.Fatalf("check not capped: %q", c)
		}
	}
	if len(got.EvidenceRefs) != 2 || got.EvidenceRefs[0] != "request" {
		t.Fatalf("refs not filtered: %v", got.EvidenceRefs)
	}
}

func TestNormalizeRejectsBadAssessment(t *testing.T) {
	raw := &rawAnalysis{Assessment: "definitely_exploit_it", Why: "because"}
	f := core.Finding{ID: "f5"}
	if _, err := normalize(raw, f, "m", core.PassDefault, nil); err == nil {
		t.Fatal("invalid assessment must be rejected")
	}
	raw = &rawAnalysis{Assessment: "likely_real", Why: "  "}
	if _, err := normalize(raw, f, "m", core.PassDefault, nil); err == nil {
		t.Fatal("empty why must be rejected")
	}
}

func TestRedactTextIdempotent(t *testing.T) {
	in := "Cookie: SessionId=abc123; Password=hunter2; JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c and bob@example.com"
	once := RedactText(in)
	if strings.Contains(once, "hunter2") || strings.Contains(once, "eyJhbGciOiJIUzI1NiJ9") || strings.Contains(once, "bob@example.com") {
		t.Fatalf("secrets survived redaction: %s", once)
	}
	twice := RedactText(once)
	if twice != once {
		t.Fatalf("redaction not idempotent:\n%s\n%s", once, twice)
	}
}

func TestTruncateRuneSafe(t *testing.T) {
	s := strings.Repeat("é", 100) // 2 bytes per rune
	got := truncate(s, 10)
	if len(got) > 10 { // ellipsis counts toward the budget
		t.Fatalf("truncate overshot: %d bytes", len(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("ellipsis missing: %q", got)
	}
	if truncate("short", 10) != "short" {
		t.Fatal("short strings must pass through")
	}
}
