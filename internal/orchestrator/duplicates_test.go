package orchestrator

// Duplicate-findings regression tests (Phase 5.3 fix): the pass brief
// grounds on recorded findings, the evidence sink's module is stable
// across intents (the dedup fingerprint's source half), and a second pass
// re-reporting the same finding collapses into one row.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/exploiter"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// TestExploiterWorkerBriefCarriesRecordedFindings pins the grounding fix:
// a pass whose task already has recorded findings receives them in its
// briefing, so it extends the campaign instead of re-reporting.
func TestExploiterWorkerBriefCarriesRecordedFindings(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "brief.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-brief"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "finish",
			Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	w := &ExploiterWorker{
		Model: model, Exec: &exploiter.PipelineExecutor{Pipe: &policy.Pipeline{}},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
		FindingsContext: func(ctx context.Context, taskID string) []FindingBrief {
			return []FindingBrief{{Title: "Admin token disclosed", Asset: "https://t.example/admin",
				Severity: "high", Status: "open", Source: "evidence"}}
		},
	}
	if _, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: scan, Target: "https://t.example"},
		Intent: &core.Intent{ID: "i-brief", TaskID: scan,
			Objective: IntentObjective(IntentKindExploit, "prove impact")},
	}); err != nil {
		t.Fatal(err)
	}
	// The pass's user briefing is the second message (system first).
	captured := model.requests[0].Messages[1].Content
	if !strings.Contains(captured, "ALREADY RECORDED FINDINGS") ||
		!strings.Contains(captured, "Admin token disclosed") {
		t.Fatalf("brief missing the recorded findings:\n%s", captured)
	}
}
