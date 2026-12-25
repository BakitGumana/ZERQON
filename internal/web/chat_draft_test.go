package web

// Phase E widening: the chat model's write path into scan history. A draft
// lands as verdict "suspected" / module "chat" against a real (file-backed)
// store; duplicates collapse; the severity allowlist and the asklist's
// write posture are enforced.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func TestDraftFindingLandsSuspected(t *testing.T) {
	st, wsID := groundingStore(t)
	d := &draftFindingTool{st: st, workspaceID: wsID}

	res, err := d.Run(context.Background(), &tools.Env{}, json.RawMessage(
		`{"title":"IDOR on /api/invoices","severity":"high","asset":"https://g1test.example/api/invoices","description":"object reference returns other tenants' data"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out struct {
		ID      string `json:"id"`
		ScanID  string `json:"scan_id"`
		Verdict string `json:"verdict"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("output: %s", res.Output)
	}
	if out.Verdict != string(core.VerdictSuspected) || out.ScanID != "scan-ground-1" {
		t.Fatalf("draft landed wrong: %+v", out)
	}
	findings, err := st.ListFindings("scan-ground-1")
	if err != nil {
		t.Fatal(err)
	}
	var draft *storage.Finding
	for i := range findings {
		if findings[i].ID == out.ID {
			draft = &findings[i]
		}
	}
	if draft == nil {
		t.Fatal("draft not persisted")
	}
	if draft.Module != "chat" || draft.Severity != core.SevHigh {
		t.Fatalf("persisted draft: %+v", draft)
	}
	if !strings.Contains(res.Summary, "operator review required") {
		t.Fatalf("summary must demand review: %s", res.Summary)
	}
}

func TestDraftFindingDuplicateCollapses(t *testing.T) {
	st, wsID := groundingStore(t)
	d := &draftFindingTool{st: st, workspaceID: wsID}
	args := json.RawMessage(`{"title":"IDOR on /api/invoices","severity":"high","description":"x"}`)
	if _, err := d.Run(context.Background(), &tools.Env{}, args); err != nil {
		t.Fatalf("first draft: %v", err)
	}
	res, err := d.Run(context.Background(), &tools.Env{}, args)
	if err != nil {
		t.Fatalf("second draft: %v", err)
	}
	if !strings.Contains(res.Summary, "duplicate") {
		t.Fatalf("summary: %s", res.Summary)
	}
	findings, err := st.ListFindings("scan-ground-1")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range findings {
		if f.Title == "IDOR on /api/invoices" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("duplicate persisted %d times", n)
	}
}

func TestDraftFindingGuards(t *testing.T) {
	st, wsID := groundingStore(t)
	d := &draftFindingTool{st: st, workspaceID: wsID}
	// Severity allowlist.
	if _, err := d.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"title":"x","severity":"catastrophic","description":"y"}`)); err == nil {
		t.Fatal("non-allowlisted severity accepted")
	}
	// Title and description required.
	if _, err := d.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"title":"x","severity":"low"}`)); err == nil {
		t.Fatal("missing description accepted")
	}
	// Unknown scan: honest refusal, not an error.
	res, err := d.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"scan_id":"nope","title":"x","severity":"low","description":"y"}`))
	if err != nil {
		t.Fatalf("unknown scan: %v", err)
	}
	if !strings.Contains(res.Summary, "unknown scan") {
		t.Fatalf("summary: %s", res.Summary)
	}
	// Risk grade: this is the write tool - it must say so.
	if d.Risk() != tools.RiskWrite {
		t.Fatal("draft_finding must be RiskWrite")
	}
}
