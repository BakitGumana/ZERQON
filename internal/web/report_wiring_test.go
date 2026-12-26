package web

// Phase 1 report-wiring tests: v2 report merge reaches chat grounding, the
// findings tool and the chat report tool (same narrative pipeline as the
// Export screen), and the narrative case file counts include the evidence
// store's findings.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// v2ReportFixture seeds a workspace-linked v2 scan row and one verified
// finding in the v2 evidence store (the classic findings table stays empty).
func v2ReportFixture(t *testing.T, scanID string) (*Server, *storage.Store, string) {
	t.Helper()
	ctx := context.Background()
	srv, _, ev, _ := newV2Server(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2report.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv.Store = st

	ws := &storage.Workspace{Name: "v2 program"}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScan(&core.ScanResult{
		ID: scanID, Target: "https://v2.example", Mode: "v2", Status: "completed", WorkspaceID: ws.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ev.AddFinding(ctx, &evidence.Finding{
		TaskID: scanID, Title: "V2-only IDOR on /api/orders", Severity: evidence.SevHigh,
		Verdict: evidence.VerdictVerified, Description: "cross-tenant order read",
		Module: "v2-worker-1", URL: "https://v2.example/api/orders", Fingerprint: "fp-v2-1",
	}); err != nil {
		t.Fatal(err)
	}
	return srv, st, ws.ID
}

func TestV2ReportMergeReachesGroundingAndFindingsTool(t *testing.T) {
	const scanID = "task-v2-report"
	srv, st, wsID := v2ReportFixture(t, scanID)

	// The report view merges the evidence-store finding and recomputes counts.
	data, err := srv.reportData(scanID)
	if err != nil {
		t.Fatalf("reportData: %v", err)
	}
	var found bool
	for _, f := range data.Findings {
		if f.Title == "V2-only IDOR on /api/orders" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verified evidence finding should read vulnerable, got %q", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("v2 evidence finding missing from merged report: %+v", data.Findings)
	}
	if data.Counts["high"] != 1 || data.Counts["verdict:vulnerable"] != 1 {
		t.Fatalf("merged counts wrong: %+v", data.Counts)
	}

	// Chat grounding sees the merged finding (not just the classic table).
	g := srv.chatGrounding(&storage.ChatSession{WorkspaceID: wsID})
	if !strings.Contains(g, "V2-only IDOR on /api/orders") {
		t.Fatalf("grounding lacks the v2 evidence finding:\n%s", g)
	}
	if !strings.Contains(g, "high=1") {
		t.Fatalf("grounding lacks merged severity counts:\n%s", g)
	}

	// The findings tool merges too; without the evidence store it would be blind.
	ft := &findingsTool{st: st, workspaceID: wsID, ev: srv.V2.Evidence}
	res, err := ft.Run(context.Background(), &tools.Env{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "V2-only IDOR on /api/orders") {
		t.Fatalf("findings tool lacks v2 evidence finding: %s", res.Output)
	}
	plain := &findingsTool{st: st, workspaceID: wsID}
	res, err = plain.Run(context.Background(), &tools.Env{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Output), "V2-only IDOR on /api/orders") {
		t.Fatalf("classic-only tool unexpectedly saw the v2 finding: %s", res.Output)
	}
}

func TestChatReportToolGeneratesStoresAndReadsNarrative(t *testing.T) {
	const scanID = "task-v2-chat-report"
	srv, st, wsID := v2ReportFixture(t, scanID)

	// isolate from the machine's real llm.json
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	rt := &reportTool{srv: srv, workspaceID: wsID}

	// No model configured yet: honest result, nothing stored, no Go error.
	res, err := rt.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"action":"generate"}`))
	if err != nil {
		t.Fatalf("no-model report must return an honest result, got err %v", err)
	}
	if !strings.Contains(res.Summary, "narrative unavailable") {
		t.Fatalf("no-model summary: %q", res.Summary)
	}
	if narr, _ := st.GetScanNarrative(scanID); narr != nil {
		t.Fatalf("narrative stored without a model: %+v", narr)
	}

	// Capturing ollama: records the prompt so we can assert the case file
	// includes the v2 evidence finding and merged counts.
	var mu sync.Mutex
	var prompts []string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "test-model"}}})
		case "/api/chat":
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			for _, m := range body.Messages {
				prompts = append(prompts, m.Content)
			}
			mu.Unlock()
			reply := `{"executive_summary":"The v2 campaign proved an IDOR on /api/orders.","key_observations":[{"title":"Cross-tenant order read","detail":"Evidence-bound in the v2 store."}],"recommended_actions":["Enforce tenant ownership checks"],"risk_story":"Any authenticated tenant can read another's orders."}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]string{"role": "assistant", "content": reply},
				"done":    true, "prompt_eval_count": 10, "eval_count": 5,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer model.Close()
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{
		"triage": false, "scraper": false, "report": true, "plan": false, "embeddings": false, "payloads": false, "agent": false,
	}); err != nil {
		t.Fatal(err)
	}

	// Generate via the chat tool (scan resolved from the workspace default).
	res, err = rt.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"action":"generate"}`))
	if err != nil {
		t.Fatalf("report generate: %v", err)
	}
	if !strings.Contains(res.Summary, "generated and stored") {
		t.Fatalf("generate summary: %q (output %s)", res.Summary, res.Output)
	}
	if !strings.Contains(string(res.Output), `"stored":true`) {
		t.Fatalf("generate output lacks stored flag: %s", res.Output)
	}
	mu.Lock()
	joined := strings.Join(prompts, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "V2-only IDOR on /api/orders") {
		t.Fatalf("narrative case file lacks the v2 finding:\n%s", joined)
	}
	if !strings.Contains(joined, "FINDINGS: 1 (critical 0, high 1, medium 0, low 0, info 0)") {
		t.Fatalf("narrative counts did not include the evidence store:\n%s", joined)
	}
	if !strings.Contains(joined, "ENGINE RISK SCORE: 10") {
		t.Fatalf("narrative risk score did not recompute from merged rows:\n%s", joined)
	}

	// Stored on the scan, so every report render carries it.
	narr, err := st.GetScanNarrative(scanID)
	if err != nil || narr == nil || !strings.Contains(narr.ExecutiveSummary, "IDOR") {
		t.Fatalf("stored narrative missing: %v %+v", err, narr)
	}
	data, err := srv.reportData(scanID)
	if err != nil || data.Narrative == nil {
		t.Fatalf("report download data lost the narrative: %v %+v", err, data.Narrative)
	}

	// get action reads the stored narrative back.
	gres, err := rt.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"action":"get"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gres.Summary, "stored AI report narrative") || !strings.Contains(string(gres.Output), "Cross-tenant order read") {
		t.Fatalf("get action: %q / %s", gres.Summary, gres.Output)
	}
}

// TestV2RunAutoNarrativeOnDone pins the auto-report contract: a campaign
// that completes writes its own narrative (one advisory pass, stored on the
// scan) without anyone clicking Generate - and error/cancelled finishes
// never auto-write, because a failed run's case file is the operator's to
// judge.
func TestV2RunAutoNarrativeOnDone(t *testing.T) {
	const scanID = "task-auto-narrative"
	srv, st, _ := v2ReportFixture(t, scanID)
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	var chatCalls int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "test-model"}}})
		case "/api/chat":
			atomic.AddInt32(&chatCalls, 1)
			reply := `{"executive_summary":"The v2 campaign proved an IDOR on /api/orders.","key_observations":[{"title":"Cross-tenant order read","detail":"Evidence-bound in the v2 store."}],"recommended_actions":["Enforce tenant ownership checks"],"risk_story":"Any authenticated tenant can read another's orders."}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]string{"role": "assistant", "content": reply},
				"done":    true, "prompt_eval_count": 10, "eval_count": 5,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer model.Close()
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{
		"triage": false, "scraper": false, "report": true, "plan": false, "embeddings": false, "payloads": false, "agent": false,
	}); err != nil {
		t.Fatal(err)
	}

	// done: the auto pass fires off the run's critical path and stores.
	srv.finishV2Run(&v2RunJob{TaskID: scanID}, "done", "", core.ReasonGoalProved)
	deadline := time.Now().Add(10 * time.Second)
	for {
		narr, nerr := st.GetScanNarrative(scanID)
		if nerr != nil {
			t.Fatal(nerr)
		}
		if narr != nil {
			if !strings.Contains(narr.ExecutiveSummary, "IDOR") {
				t.Fatalf("auto narrative summary = %q", narr.ExecutiveSummary)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the auto narrative never landed after a done finish")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if atomic.LoadInt32(&chatCalls) != 1 {
		t.Fatalf("model chat calls = %d, want exactly one narrative pass", atomic.LoadInt32(&chatCalls))
	}

	// cancelled: never auto-writes.
	if err := st.DeleteScanNarrative(scanID); err != nil {
		t.Fatal(err)
	}
	srv.finishV2Run(&v2RunJob{TaskID: scanID}, "cancelled", "")
	time.Sleep(300 * time.Millisecond)
	if atomic.LoadInt32(&chatCalls) != 1 {
		t.Fatalf("a cancelled finish triggered %d extra narrative passes", atomic.LoadInt32(&chatCalls)-1)
	}
	if narr, _ := st.GetScanNarrative(scanID); narr != nil {
		t.Fatal("a cancelled finish auto-wrote a narrative")
	}
}
