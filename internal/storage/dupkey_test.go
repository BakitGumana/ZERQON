package storage

// The live failure: the v2 exploiter's report_finding carries NO id, so the
// store inserted an empty-string primary key - the first report landed with
// id='', and every later differently-worded claim (different fingerprint)
// collided on the primary key and the pass lost its finding. The store now
// owns identity when the caller leaves it empty, and a duplicate-key insert
// (the parallel-report race: two workers prove the same exposure between
// one dedup SELECT and the next) merges into the winner's row.

import (
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestAddFindingEmptyIDGetsGeneratedIdentity(t *testing.T) {
	s := openTest(t)
	const scan = "scan-empty-id"
	if err := s.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	// First report: no id, one wording of the claim.
	first := &core.Finding{
		ScanID: scan, Title: "Unauthenticated full student roster exposure via Base44 entity API (PII + share tokens)",
		Severity: core.SevCritical, Verdict: core.VerdictSuspected, Confidence: 0.3,
		Asset: "https://t.example/api/students", Module: "exploiter",
		Fingerprint: core.FindingFingerprint("exploiter", "https://t.example/api/students", "roster exposure v1"),
		Evidence:    []core.Evidence{{Kind: "note", Content: "first pass proof"}},
	}
	if err := s.AddFinding(first); err != nil {
		t.Fatal(err)
	}
	if first.ID == "" {
		t.Fatal("the store must assign an id when the caller leaves it empty")
	}

	// Later report: still no id, a DIFFERENTLY-WORDED claim (different
	// fingerprint, so the dedup misses) - this is the insert that used to
	// collide on the empty primary key and lose the finding.
	second := &core.Finding{
		ScanID: scan, Title: "Student roster with QR check-in tokens exposed via base44 entity API",
		Severity: core.SevCritical, Verdict: core.VerdictSuspected, Confidence: 0.3,
		Asset: "https://t.example/api/students", Module: "exploiter",
		Fingerprint: core.FindingFingerprint("exploiter", "https://t.example/api/students", "roster exposure v2"),
		Evidence:    []core.Evidence{{Kind: "note", Content: "second pass proof"}},
	}
	if err := s.AddFinding(second); err != nil {
		t.Fatalf("differently-worded claims must store, not collide: %v", err)
	}
	if second.ID == "" || second.ID == first.ID {
		t.Fatalf("second report needs its own generated id: %q", second.ID)
	}

	findings, err := s.ListFindings(scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
}

func TestAddFindingSameFingerprintStillMerges(t *testing.T) {
	s := openTest(t)
	const scan = "scan-merge"
	if err := s.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	fp := core.FindingFingerprint("exploiter", "https://t.example/api/students", "same claim")
	first := &core.Finding{
		ScanID: scan, Title: "roster exposed",
		Severity: core.SevHigh, Verdict: core.VerdictSuspected, Confidence: 0.3,
		Asset: "https://t.example/api/students", Module: "exploiter",
		Fingerprint: fp,
		Evidence:    []core.Evidence{{Kind: "note", Content: "first proof"}},
	}
	if err := s.AddFinding(first); err != nil {
		t.Fatal(err)
	}
	second := &core.Finding{
		ScanID: scan, Title: "roster exposed (stronger pass)",
		Severity: core.SevCritical, Verdict: core.VerdictVulnerable, Confidence: 0.9,
		Asset: "https://t.example/api/students", Module: "exploiter",
		Fingerprint: fp,
		Evidence:    []core.Evidence{{Kind: "note", Content: "stronger proof"}},
	}
	if err := s.AddFinding(second); err != nil {
		t.Fatal(err)
	}
	findings, err := s.ListFindings(scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("same fingerprint must merge into one row: %d", len(findings))
	}
	if findings[0].Verdict != core.VerdictVulnerable || findings[0].Confidence != 0.9 {
		t.Fatalf("merged row not upgraded: %+v", findings[0])
	}
	if len(findings[0].EvidenceRows) != 2 {
		t.Fatalf("evidence must merge: %d rows", len(findings[0].EvidenceRows))
	}
}
