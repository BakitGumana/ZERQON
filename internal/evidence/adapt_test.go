package evidence

// The v2→report bridge: evidence-store findings convert to the classic
// findings shape with their bound proof, and the merge dedupes against
// the table's rows (fingerprint + title/asset) so a chat draft restating
// an engine finding reports once - as the engine's verified row.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func v1Row(id, title, asset, module string) storage.Finding {
	return storage.Finding{Finding: core.Finding{ID: id, Title: title, Asset: asset, Module: module}}
}

func hasRow(rows []storage.Finding, id string) bool {
	for _, f := range rows {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestMergeIntoFindingsConvertsAndDedupes(t *testing.T) {
	st := NewMemoryStore()
	ctx := context.Background()
	taskID := "task-v2-1"

	// The campaign's finding with bound proof.
	vf := &Finding{
		ID: "vf-1", TaskID: taskID, Title: "Unauthenticated entity API exposes PII",
		Severity: SevHigh, Verdict: VerdictVerified, Confidence: 0.9,
		URL: "https://t.example/api/entities/Student", Module: "v2-worker",
		Fingerprint: "fp-v2-1",
	}
	if _, _, err := st.AddFinding(ctx, vf); err != nil {
		t.Fatalf("add v2 finding: %v", err)
	}
	if err := st.AddEvidence(ctx, &Evidence{
		ID: "ev-1", TaskID: taskID, FindingID: vf.ID, POE: POEResponseBodyQuote,
		Quote: `{"count":716}`, VerifyStatus: VerifyVerified,
	}); err != nil {
		t.Fatalf("add evidence: %v", err)
	}

	// The classic table already holds: a chat draft restating the SAME
	// finding (dup by title+asset) and an unrelated v1 finding (kept).
	existing := []storage.Finding{
		v1Row("f-chat", "unauthenticated Entity API exposes PII", "https://t.example/api/entities/Student", "chat"),
		v1Row("f-v1", "CSP missing", "/", "headers"),
	}

	merged, err := MergeIntoFindings(ctx, existing, st, taskID, 100)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("merged rows = %d, want 2 (the chat draft is REPLACED by the engine's verified row, f-v1 stays)", len(merged))
	}
	var v2row *storage.Finding
	for i := range merged {
		if merged[i].ID == vf.ID {
			v2row = &merged[i]
		}
	}
	if v2row == nil {
		t.Fatal("engine row missing from the merge")
	}
	// The vocabulary alignment: v2 "verified" reads as the classic table's
	// "vulnerable" - the strongest claim either store makes.
	if v2row.Verdict != core.VerdictVulnerable || v2row.Severity != core.SevHigh {
		t.Fatalf("verdict/severity mapping broken: %+v", v2row)
	}
	if v2row.ScanID != taskID {
		t.Fatalf("scan id = %q, want the task id", v2row.ScanID)
	}
	if len(v2row.EvidenceRows) != 1 || v2row.EvidenceRows[0].Content != `{"count":716}` {
		t.Fatalf("bound proof lost: %+v", v2row.EvidenceRows)
	}
	// The chat draft (the duplicate) did not survive the merge; the
	// unrelated v1 row did.
	for _, f := range merged {
		if f.ID == "f-chat" {
			t.Fatal("the chat duplicate should have been replaced by the engine row")
		}
	}
	if !hasRow(merged, "f-v1") {
		t.Fatal("the unrelated v1 row must survive the merge")
	}
}

func TestMergeIntoFindingsNilSafeAndEmpty(t *testing.T) {
	existing := []storage.Finding{v1Row("f1", "x", "/", "m")}
	// Nil store: unchanged.
	merged, err := MergeIntoFindings(context.Background(), existing, nil, "task", 100)
	if err != nil || len(merged) != 1 {
		t.Fatalf("nil store must be a no-op: %v, %d", err, len(merged))
	}
	// Empty store: unchanged.
	merged, err = MergeIntoFindings(context.Background(), existing, NewMemoryStore(), "task", 100)
	if err != nil || len(merged) != 1 {
		t.Fatalf("empty v2 history must be a no-op: %v, %d", err, len(merged))
	}
	// Empty task id: unchanged (v1 scans have no v2 history).
	merged, err = MergeIntoFindings(context.Background(), existing, NewMemoryStore(), "", 100)
	if err != nil || len(merged) != 1 {
		t.Fatalf("empty task id must be a no-op: %v, %d", err, len(merged))
	}
}

func TestStorageFindingFieldMapping(t *testing.T) {
	f := Finding{
		ID: "vf-1", TaskID: "task-9", Title: "T", Severity: SevCritical,
		Verdict: VerdictSuspected, Confidence: 0.77, URL: "https://t.example/x",
		Module: "v2-worker", Description: "d", Remediation: "r",
		Fingerprint: "fp-1",
	}
	row := f.StorageFinding([]core.Evidence{{Kind: "response", Content: `{"a":1}`}})
	if row.ID != "vf-1" || row.ScanID != "task-9" || row.Title != "T" {
		t.Fatalf("identity mapping broken: %+v", row)
	}
	// Suspected stays suspected - nothing is upgraded beyond the proof.
	if row.Verdict != core.VerdictSuspected || row.Severity != core.SevCritical || row.Confidence != 0.77 {
		t.Fatalf("verdict fields mapping broken: %+v", row)
	}
	if row.Asset != "https://t.example/x" || row.Module != "v2-worker" || row.Fingerprint != "fp-1" {
		t.Fatalf("context mapping broken: %+v", row)
	}
	if len(row.EvidenceRows) != 1 || row.EvidenceRows[0].Kind != "response" || !strings.Contains(row.EvidenceRows[0].Content, `"a":1`) {
		t.Fatalf("evidence rows mapping broken: %+v", row.EvidenceRows)
	}
}
