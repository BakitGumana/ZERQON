package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

func seed(t *testing.T) *storage.Store {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	res := &core.ScanResult{ID: "scan-1", Target: "https://demo.test", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f1", ScanID: "scan-1", Title: "Exposed /.env", Severity: core.SevCritical,
		Verdict: core.VerdictVulnerable, Confidence: 0.77, Asset: "https://demo.test/.env",
		Module: "exposed_files", Description: "Secrets exposed.", Remediation: "Remove the file.",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f2", ScanID: "scan-1", Title: "CSP missing", Severity: core.SevMedium,
		Verdict: core.VerdictVulnerable, Confidence: 0.95, Module: "headers",
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRenderAllFormats(t *testing.T) {
	st := seed(t)
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"html", "json", "markdown", "sarif"} {
		out, err := Render(d, format)
		if err != nil {
			t.Errorf("%s: %v", format, err)
			continue
		}
		if len(out) < 50 {
			t.Errorf("%s: suspiciously short output", format)
		}
		if format == "html" && !strings.Contains(string(out), "Exposed /.env") {
			t.Errorf("html missing finding title")
		}
		if format == "sarif" {
			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Errorf("sarif not valid JSON: %v", err)
			}
			if doc["version"] != "2.1.0" {
				t.Errorf("sarif version wrong")
			}
		}
	}
	if _, err := Render(d, "yaml"); err == nil {
		t.Error("unknown format must error")
	}
}

func TestBuildMissingScan(t *testing.T) {
	st := seed(t)
	if _, err := Build(st, "nope"); err == nil {
		t.Error("expected error for missing scan")
	}
}

// TestReportImpactEconomicsAndNotes (Sessions 3b/3c/3f): the workspace's
// asset-value context leads the executive summary, a chain's kill-chain
// stage lands in the kill-chain section, and notes flow into the report.
func TestReportImpactEconomicsAndNotes(t *testing.T) {
	st := seed(t)
	// workspace with asset context + scan attached
	ws := &storage.Workspace{ID: "ws-1", Name: "LMS program", AssetContext: "LMS holding 40,000 student PII records"}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if err := st.SetScanWorkspace("scan-1", "ws-1"); err != nil {
		t.Fatal(err)
	}
	// a chain finding with kill-chain evidence (as the pipeline persists it)
	chain := &core.Finding{
		ID: "c1", ScanID: "scan-1", Title: "Chained: bulk data extraction", Severity: core.SevCritical,
		Verdict: core.VerdictVulnerable, Confidence: 0.9, Module: "chaining",
		Fingerprint: "chain-bulk",
		Description: "Impact first: this target holds \"LMS holding 40,000 student PII records\" — ...",
	}
	chain.Evidence = append(chain.Evidence,
		core.Evidence{Kind: "reasoning", Content: "kill-chain stage: impact — a monetizable end state: data leaves, money moves, systems break"},
		core.Evidence{Kind: "attack", Content: "1. enumerate IDs\n2. script the range"},
	)
	if err := st.AddFinding(chain); err != nil {
		t.Fatal(err)
	}
	// notes: one per-finding, one run note
	if err := st.AddNote(&storage.Note{ScanID: "scan-1", Fingerprint: "chain-bulk", Body: "confirmed manually with 3 accounts"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNote(&storage.Note{ScanID: "scan-1", Body: "client approved retesting on the 20th"}); err != nil {
		t.Fatal(err)
	}

	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	md, err := Render(d, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	s := string(md)
	if !strings.Contains(s, "40,000 student PII records") {
		t.Error("executive summary missing the asset-context line")
	}
	if !strings.Contains(s, "Kill chain") || !strings.Contains(s, "**impact**") {
		t.Error("kill-chain section missing or stage tags absent")
	}
	if !strings.Contains(s, "confirmed manually with 3 accounts") {
		t.Error("per-finding note missing from details")
	}
	if !strings.Contains(s, "Hunter's notebook") {
		t.Error("notebook section missing")
	}
	html, err := Render(d, "html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "40,000 student PII records") {
		t.Error("html missing asset-context line")
	}
}

// TestBountyTemplate (Session 3e): impact-first submission with suggested
// severity, attack path, evidence and remediation.
func TestBountyTemplate(t *testing.T) {
	st := seed(t)
	ws := &storage.Workspace{ID: "ws-2", Name: "Acme", AssetContext: "fintech app moving customer payments"}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	_ = st.SetScanWorkspace("scan-1", "ws-2")
	if err := st.AddNote(&storage.Note{ScanID: "scan-1", Body: "program pays bounties for auth issues"}); err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	b := Bounty(d)
	for _, want := range []string{
		"# Vulnerability submission — https://demo.test",
		"fintech app moving customer payments",
		"## Impact", "## Suggested severity", "critical",
		"## Attack path & reproduction", "## Remediation",
		"program pays bounties for auth issues",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("bounty template missing %q", want)
		}
	}
}
