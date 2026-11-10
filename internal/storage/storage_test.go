package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := OpenFile(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestScanRoundtrip(t *testing.T) {
	s := openTest(t)
	res := &core.ScanResult{
		ID:        "11111111-1111-1111-1111-111111111111",
		Target:    "example.com",
		Mode:      "safe",
		Status:    "running",
		StartedAt: time.Now(),
		Settings:  map[string]string{"rate": "2"},
	}
	if err := s.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAsset(res.ID, core.Asset{Value: "api.example.com", AssetType: "subdomain"}); err != nil {
		t.Fatal(err)
	}

	f := &core.Finding{
		ID:          "22222222-2222-2222-2222-222222222222",
		ScanID:      res.ID,
		Title:       "Exposed .env file",
		Severity:    core.SevHigh,
		Verdict:     core.VerdictVulnerable,
		Confidence:  0.98,
		Asset:       "example.com/.env",
		Module:      "exposed_files",
		Fingerprint: "exposed_files|/.env|exposed-file",
		Evidence: []core.Evidence{
			{Kind: "diff", Content: "- baseline\n+ payload"},
		},
	}
	if err := s.AddFinding(f); err != nil {
		t.Fatal(err)
	}

	findings, err := s.ListFindings(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	got := findings[0]
	if got.Title != f.Title || got.Severity != core.SevHigh || got.Verdict != core.VerdictVulnerable {
		t.Errorf("finding roundtrip mismatch: %+v", got.Finding)
	}
	if len(got.EvidenceRows) != 1 || got.EvidenceRows[0].Kind != "diff" {
		t.Errorf("evidence not hydrated: %+v", got.EvidenceRows)
	}

	counts, err := s.CountFindings(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts["high"] != 1 {
		t.Errorf("counts: %+v", counts)
	}
}

func TestTriageMemory(t *testing.T) {
	s := openTest(t)
	fp := "module|asset|kind"

	st, err := s.TriageStatus(fp)
	if err != nil || st != "" {
		t.Fatalf("unknown fp should return empty, got %q err %v", st, err)
	}
	if err := s.Triage(fp, "false_positive", "custom 404 page"); err != nil {
		t.Fatal(err)
	}
	if err := s.Triage(fp, "confirmed", ""); err != nil {
		t.Fatal(err)
	}
	st, err = s.TriageStatus(fp)
	if err != nil {
		t.Fatal(err)
	}
	if st != "confirmed" {
		t.Errorf("triage update failed: %q", st)
	}
}

func TestFinishScan(t *testing.T) {
	s := openTest(t)
	res := &core.ScanResult{ID: "33333333-3333-3333-3333-333333333333", Target: "t", Mode: "safe"}
	if err := s.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishScan(res.ID, "completed"); err != nil {
		t.Fatal(err)
	}
}
