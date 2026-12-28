package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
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

// TestAddFindingDedupsByScanFingerprint pins the v1 table dedup: a second
// report with the same (scan, fingerprint) merges its evidence into the
// existing row instead of piling up duplicates; distinct fingerprints and
// fingerprint-less rows still insert separately.
func TestAddFindingDedupsByScanFingerprint(t *testing.T) {
	s := openTest(t)
	const scan = "scan-v1-dedup"
	if err := s.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	fp := core.FindingFingerprint("scraper_secret", "https://t.example/app.js", "jwt token|secret-1")
	first := &core.Finding{
		ID: "f-first", ScanID: scan, Title: "jwt token exposed - /app.js",
		Severity: core.SevMedium, Verdict: core.VerdictSuspected, Confidence: 0.5,
		Asset: "https://t.example/app.js", Module: "scraper_secret",
		Fingerprint: fp,
		Evidence:    []core.Evidence{{Kind: "note", Content: "pass 1"}},
	}
	if err := s.AddFinding(first); err != nil {
		t.Fatal(err)
	}
	second := &core.Finding{
		ID: "f-second", ScanID: scan, Title: "jwt token exposed - /app.js",
		Severity: core.SevMedium, Verdict: core.VerdictVulnerable, Confidence: 0.95,
		Asset: "https://t.example/app.js", Module: "scraper_secret",
		Fingerprint: fp,
		Evidence:    []core.Evidence{{Kind: "note", Content: "pass 2"}},
	}
	if err := s.AddFinding(second); err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("merged finding id = %q, want existing %q", second.ID, first.ID)
	}
	// A distinct fingerprint on the same asset stays its own row.
	other := &core.Finding{
		ID: "f-other", ScanID: scan, Title: "api key exposed - /app.js",
		Severity: core.SevHigh, Verdict: core.VerdictVulnerable, Confidence: 0.95,
		Asset: "https://t.example/app.js", Module: "scraper_secret",
		Fingerprint: core.FindingFingerprint("scraper_secret", "https://t.example/app.js", "api key|secret-2"),
	}
	if err := s.AddFinding(other); err != nil {
		t.Fatal(err)
	}
	// Fingerprint-less rows keep the legacy insert path (two rows).
	for _, id := range []string{"f-nofp-1", "f-nofp-2"} {
		if err := s.AddFinding(&core.Finding{ID: id, ScanID: scan, Title: "legacy " + id,
			Severity: core.SevInfo, Module: "legacy"}); err != nil {
			t.Fatal(err)
		}
	}

	findings, err := s.ListFindings(scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 4 {
		t.Fatalf("findings = %d, want 4 (2 deduped + 1 distinct + 2 fingerprint-less)", len(findings))
	}
	var merged *Finding
	for i := range findings {
		if findings[i].ID == "f-first" {
			merged = &findings[i]
		}
	}
	if merged == nil {
		t.Fatal("merged finding missing")
	}
	if merged.Verdict != core.VerdictVulnerable || merged.Confidence != 0.95 {
		t.Fatalf("merged row not upgraded: verdict=%s conf=%v", merged.Verdict, merged.Confidence)
	}
	if len(merged.EvidenceRows) != 2 {
		t.Fatalf("merged row evidence rows = %d, want 2", len(merged.EvidenceRows))
	}
}

func TestTriageMemory(t *testing.T) {
	s := openTest(t)
	fp := "module|asset|kind"

	st, err := s.TriageStatus(fp)
	if err != nil || st != "" {
		t.Fatalf("unknown fp should return empty, got %q err %v", st, err)
	}
	if err := s.Triage(fp, "false_positive", "custom 404 page", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Triage(fp, "confirmed", "", 0); err != nil {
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

// TestFailStaleRunningScans covers the runner + heartbeat cleanup rules.
func TestFailStaleRunningScans(t *testing.T) {
	s := openTest(t)
	now := time.Now()
	mk := func(id, runner string) *core.ScanResult {
		return &core.ScanResult{ID: id, Target: "t", Mode: "safe", Status: "running",
			StartedAt: now, Settings: map[string]string{"runner": runner}}
	}
	web, live, dead := mk("web-scan", "web"), mk("live-cli", "cli"), mk("dead-cli", "cli")
	for _, r := range []*core.ScanResult{web, live, dead} {
		if err := s.CreateScan(r); err != nil {
			t.Fatal(err)
		}
	}
	// both CLI scans heartbeat; then the dead one goes stale
	if err := s.UpdateScanRequests(live.ID, 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateScanRequests(dead.ID, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE scans SET heartbeat_at = ? WHERE id = ?`, now.Add(-2*time.Hour), dead.ID); err != nil {
		t.Fatal(err)
	}

	if err := s.FailStaleWebRunningScans(); err != nil {
		t.Fatal(err)
	}

	get := func(id string) string {
		r, err := s.GetScan(id)
		if err != nil || r == nil {
			t.Fatalf("get %s: %v", id, err)
		}
		return r.Status
	}
	if got := get(web.ID); got != "failed" {
		t.Errorf("web scan with dead console: %s, want failed", got)
	}
	if got := get(live.ID); got != "running" {
		t.Errorf("live CLI scan: %s, want running", got)
	}
	if got := get(dead.ID); got != "failed" {
		t.Errorf("stale CLI scan: %s, want failed", got)
	}
}

// TestListFindingsHydratesTriage: decisions show up in the findings API.
func TestListFindingsHydratesTriage(t *testing.T) {
	s := openTest(t)
	res := &core.ScanResult{ID: "scan-triage", Target: "t", Mode: "safe", Status: "running", StartedAt: time.Now()}
	if err := s.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	f := &core.Finding{ID: "f-triage", ScanID: res.ID, Title: "t", Severity: core.SevLow,
		Verdict: core.VerdictVulnerable, Fingerprint: "fp-triage"}
	if err := s.AddFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := s.Triage("fp-triage", "false_positive", "custom 404", 0); err != nil {
		t.Fatal(err)
	}
	fs, err := s.ListFindings(res.ID)
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings: err=%v n=%d", err, len(fs))
	}
	if fs[0].TriageStatus != "false_positive" {
		t.Errorf("triage status = %q, want false_positive", fs[0].TriageStatus)
	}
}

// TestTriageTTLExpiry (v4 A1, H-05): a false_positive with a TTL stops
// suppressing once the TTL lapses - the lapsed row is pruned on read.
func TestTriageTTLExpiry(t *testing.T) {
	s := openTest(t)
	fp := "module|asset|kind-ttl"
	if err := s.Triage(fp, "false_positive", "noisy custom 404", 7); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.TriageStatus(fp); st != "false_positive" {
		t.Fatalf("fresh TTL decision must suppress, got %q", st)
	}
	// force the TTL into the past (no sleeping)
	past := time.Now().AddDate(0, 0, -8)
	if _, err := s.db.Exec(`UPDATE triage SET expires_at = ? WHERE fingerprint = ?`, past, fp); err != nil {
		t.Fatal(err)
	}
	st, err := s.TriageStatus(fp)
	if err != nil || st != "" {
		t.Fatalf("lapsed FP must stop suppressing, got %q err %v", st, err)
	}
	// the lapsed row is pruned lazily
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM triage WHERE fingerprint = ?`, fp).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("lapsed row should be pruned, %d rows remain", n)
	}
	// next scan re-arms the suppression cleanly
	if err := s.Triage(fp, "false_positive", "", 7); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.TriageStatus(fp); st != "false_positive" {
		t.Fatalf("re-triage after expiry must re-arm, got %q", st)
	}
}

// TestTriageUnSuppress (v4 A1): re-triage flips the decision - the
// un-suppress path for a forever-FP the operator changed their mind about.
func TestTriageUnSuppress(t *testing.T) {
	s := openTest(t)
	fp := "module|asset|kind-unsuppress"
	if err := s.Triage(fp, "false_positive", "looked fake", 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.TriageStatus(fp); st != "false_positive" {
		t.Fatalf("FP should suppress, got %q", st)
	}
	if err := s.Triage(fp, "confirmed", "actually real", 0); err != nil {
		t.Fatal(err)
	}
	st, err := s.TriageStatus(fp)
	if err != nil || st != "confirmed" {
		t.Fatalf("un-suppress via re-triage failed: %q err %v", st, err)
	}
}

// TestSuppressedCandidates (v4 A2, H-06): suppressed candidates are persisted
// with reason + candidate JSON, listed, counted, and deletable.
func TestSuppressedCandidates(t *testing.T) {
	s := openTest(t)
	res := &core.ScanResult{ID: "44444444-4444-4444-4444-444444444444", Target: "t", Mode: "safe", Status: "completed"}
	if err := s.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSuppressed(&SuppressedCandidate{
		ScanID: res.ID, Fingerprint: "mod|/x|kind", Module: "mod", Kind: "kind",
		Title: "would-be finding", Reason: "soft-404: payload indistinguishable from baseline",
		Candidate: `{"url":"http://x.test/x"}`,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListSuppressed(res.ID)
	if err != nil || len(got) != 1 {
		t.Fatalf("list suppressed: err=%v n=%d", err, len(got))
	}
	if got[0].Reason == "" || got[0].Candidate == "{}" {
		t.Fatalf("reason/candidate must persist: %+v", got[0])
	}
	if n, _ := s.CountSuppressed(res.ID); n != 1 {
		t.Fatalf("count = %d, want 1", n)
	}
	if err := s.DeleteSuppressed(got[0].ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountSuppressed(res.ID); n != 0 {
		t.Fatalf("count after delete = %d, want 0", n)
	}
}
