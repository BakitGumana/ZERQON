package storage

// C10 storage tests: facts CRUD + the workspace triage prior.

import (
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestFactsCRUD(t *testing.T) {
	st, err := OpenFile(filepath.Join(t.TempDir(), "facts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateWorkspace(&Workspace{ID: "ws", Name: "w"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFact(&Fact{WorkspaceID: "ws", Kind: FactAuthWall, Key: "/admin", Value: "401 wall"}); err != nil {
		t.Fatal(err)
	}
	// upsert: same kind+key refreshes, no duplicate
	if err := st.UpsertFact(&Fact{WorkspaceID: "ws", Kind: FactAuthWall, Key: "/admin", Value: "401 wall (confirmed)"}); err != nil {
		t.Fatal(err)
	}
	facts, err := st.ListFacts("ws")
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("facts %d, want 1 (upsert deduped)", len(facts))
	}
	if facts[0].Value != "401 wall (confirmed)" {
		t.Errorf("upsert did not refresh the value: %q", facts[0].Value)
	}
	if err := st.DeleteFact(facts[0].ID); err != nil {
		t.Fatal(err)
	}
	if facts, _ := st.ListFacts("ws"); len(facts) != 0 {
		t.Fatal("delete failed")
	}
}

func TestWorkspaceTriagePrior(t *testing.T) {
	st, err := OpenFile(filepath.Join(t.TempDir(), "prior.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateWorkspace(&Workspace{ID: "ws", Name: "w"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScan(&core.ScanResult{ID: "s1", Target: "https://x.test", Mode: "safe",
		Status: "completed", WorkspaceID: "ws"}); err != nil {
		t.Fatal(err)
	}
	// two triaged ai_agent findings: one FP, one confirmed → rate 0.5
	for i, fp := range []string{"fp-a", "fp-b"} {
		if err := st.AddFinding(&core.Finding{ID: string(rune('f')) + string(rune('0'+i)), ScanID: "s1",
			Title: "sig " + fp, Severity: core.SevLow, Verdict: core.VerdictSuspected,
			Confidence: 0.3, Module: "ai_agent", Fingerprint: fp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Triage("fp-a", "false_positive", "", 0); err != nil {
		t.Fatal(err)
	}
	rate, n, err := st.WorkspaceTriagePrior("ws", "ai_agent")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || rate != 0.5 {
		t.Fatalf("prior: rate=%.2f n=%d, want 0.50/2", rate, n)
	}
}
