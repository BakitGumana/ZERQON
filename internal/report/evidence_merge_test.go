package report

// BuildWithEvidence: a v2 campaign's findings ride into the report next
// to the classic table's rows; a chat draft of the same finding collapses
// into the engine's verified row; v1-only reports render unchanged.

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func v2EvidenceStore(t *testing.T, taskID string) evidence.Store {
	t.Helper()
	st := evidence.NewMemoryStore()
	ctx := context.Background()
	vf := &evidence.Finding{
		ID: "vf-1", TaskID: taskID, Title: "Unauthenticated entity API exposes student PII",
		Severity: evidence.SevCritical, Verdict: evidence.VerdictVerified, Confidence: 0.9,
		URL: "https://lab.local/api/entities/Student", Module: "v2-worker", Fingerprint: "fp-v2",
	}
	if _, _, err := st.AddFinding(ctx, vf); err != nil {
		t.Fatal(err)
	}
	if err := st.AddEvidence(ctx, &evidence.Evidence{
		ID: "ev-1", TaskID: taskID, FindingID: vf.ID,
		POE: evidence.POEResponseBodyQuote, Quote: `{"count":716}`,
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestBuildWithEvidenceMergesV2Findings(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "merge.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	taskID := "scan-v2-1" // a v2 run IS a scan row
	if err := st.CreateScan(&core.ScanResult{ID: taskID, Target: "https://lab.local", Mode: "v2", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f-v1", ScanID: taskID, Title: "CSP missing", Severity: core.SevMedium,
		Verdict: core.VerdictVulnerable, Module: "headers", Fingerprint: "fp-v1",
	}); err != nil {
		t.Fatal(err)
	}

	d, err := BuildWithEvidence(st, v2EvidenceStore(t, taskID), taskID)
	if err != nil {
		t.Fatalf("BuildWithEvidence: %v", err)
	}
	if len(d.Findings) != 2 {
		t.Fatalf("findings = %d, want 2 (v1 row + v2 row)", len(d.Findings))
	}
	// The v2 row is in, with the aligned verdict vocabulary.
	var v2row *storage.Finding
	for i := range d.Findings {
		if d.Findings[i].Module == "v2-worker" {
			v2row = &d.Findings[i]
		}
	}
	if v2row == nil {
		t.Fatal("v2 finding missing from the merged report")
	}
	if v2row.Verdict != core.VerdictVulnerable {
		t.Fatalf("v2 verified must read as vulnerable: %+v", v2row)
	}
	// Counts and the risk score recompute from the merged rows.
	if d.Counts["critical"] != 1 || d.Counts["verdict:vulnerable"] != 2 || d.Counts["medium"] != 1 {
		t.Fatalf("merged counts wrong: %+v", d.Counts)
	}
	if d.Risk != storage.RiskScore(d.Counts) {
		t.Fatal("risk score not recomputed")
	}
	// The rendered report carries the v2 row (its engine verdict line too).
	md, err := Render(d, "md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Unauthenticated entity API exposes student PII", "v2-worker", "| critical | vulnerable |"} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
}

func TestBuildWithEvidenceV1OnlyUnchanged(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v1only.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.CreateScan(&core.ScanResult{ID: "scan-1", Target: "https://lab.local", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f1", ScanID: "scan-1", Title: "CSP missing", Severity: core.SevMedium,
		Verdict: core.VerdictVulnerable, Module: "headers", Fingerprint: "fp-1",
	}); err != nil {
		t.Fatal(err)
	}
	// Nil evidence store: identical to Build.
	a, err := BuildWithEvidence(st, nil, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Findings) != len(b.Findings) || a.Risk != b.Risk {
		t.Fatal("nil evidence store changed the report")
	}
	// An evidence store with nothing for this task: also identical.
	c, err := BuildWithEvidence(st, evidence.NewMemoryStore(), "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Findings) != 1 {
		t.Fatalf("empty v2 history must be a no-op: %d rows", len(c.Findings))
	}
}

func TestBuildWithEvidenceChatDraftCollapses(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "draft.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	taskID := "scan-v2-2"
	if err := st.CreateScan(&core.ScanResult{ID: taskID, Target: "https://lab.local", Mode: "v2", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	// The chat drafted the same finding the campaign verified.
	if err := st.AddFinding(&core.Finding{
		ID: "f-draft", ScanID: taskID, Title: "Unauthenticated entity API exposes student PII",
		Severity: core.SevCritical, Verdict: core.VerdictSuspected, Module: "chat",
		Asset: "https://lab.local/api/entities/Student", Fingerprint: "chat-abc",
	}); err != nil {
		t.Fatal(err)
	}
	d, err := BuildWithEvidence(st, v2EvidenceStore(t, taskID), taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Findings) != 1 {
		t.Fatalf("rows = %d, want 1 (the engine row replaced the draft)", len(d.Findings))
	}
	if d.Findings[0].Module != "v2-worker" || d.Findings[0].Verdict != core.VerdictVulnerable {
		t.Fatalf("the weaker draft survived instead of the engine row: %+v", d.Findings[0])
	}
	if d.Counts["verdict:suspected"] != 0 || d.Counts["verdict:vulnerable"] != 1 {
		t.Fatalf("recount lied: %+v", d.Counts)
	}
}
