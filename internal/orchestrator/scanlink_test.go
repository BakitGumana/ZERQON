package orchestrator

// Phase 1 runtime wiring: a v2 campaign's scan row carries the operator's
// workspace (so the per-workspace Export screen lists it) and reaches a
// terminal scan status when the engine finishes (so Export's completed
// filter lets it through).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestBuildRuntimeLinksWorkspaceAndCompletesScan(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>ws-link</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "wslink.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ws := &storage.Workspace{Name: "linked program"}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}

	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"Linked finding","severity":"medium","description":"from the linked campaign"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
			Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	// The AI planner plans the run (recon, then the exploit pass the
	// script drives); the workspace link is what this test pins.
	model.planJSON = planScript
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target.URL, Mode: "v2", Store: st, Model: model,
		TaskID: "task-ws-linked", WorkspaceID: ws.ID,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	scan, err := st.GetScan("task-ws-linked")
	if err != nil || scan == nil {
		t.Fatalf("scan row: %v %v", scan, err)
	}
	if scan.WorkspaceID != ws.ID {
		t.Fatalf("scan workspace = %q, want %q", scan.WorkspaceID, ws.ID)
	}
	if scan.Status != "running" {
		t.Fatalf("scan status before run = %q, want running", scan.Status)
	}
	if err := eng.Run(context.Background(), task); err != nil {
		t.Fatalf("engine run: %v", err)
	}
	scan, err = st.GetScan("task-ws-linked")
	if err != nil || scan == nil {
		t.Fatalf("scan row after run: %v %v", scan, err)
	}
	if scan.Status != "completed" {
		t.Fatalf("scan status after run = %q, want completed", scan.Status)
	}
	if scan.WorkspaceID != ws.ID {
		t.Fatalf("scan workspace changed to %q", scan.WorkspaceID)
	}
}
