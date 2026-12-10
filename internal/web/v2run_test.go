package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// fakeOllamaJSON serves the planner's ChatJSON + the exploiter worker's
// tool-calling Chat turns. One endpoint covers both consumers because the
// runtime shares one model.
func fakeOllamaV2(t *testing.T, plannerReplies []string, chatReplies []llm.ChatReply) *httptest.Server {
	pi, ci := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/chat"):
			var body struct {
				Format   string `json:"format"`
				Stream   bool   `json:"stream"`
				Messages []struct {
					Role string `json:"role"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			// Two-shape replies: json format = planner (ChatJSON), free
			// shape = exploiter tool loop.
			if body.Format == "json" {
				reply := `{"action":"noop"}`
				if pi < len(plannerReplies) {
					reply = plannerReplies[pi]
					pi++
				}
				_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + jsonQuoteStr(reply) + `},"done":true,"done_reason":"stop","prompt_eval_count":5,"eval_count":1}`))
				return
			}
			reply := llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}
			if ci < len(chatReplies) {
				reply = chatReplies[ci]
				ci++
			}
			toolCalls := []map[string]any{}
			for _, tc := range reply.ToolCalls {
				toolCalls = append(toolCalls, map[string]any{
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": json.RawMessage(tc.Args),
					},
				})
			}
			msg := map[string]any{"role": "assistant", "content": reply.Content}
			if len(toolCalls) > 0 {
				msg["tool_calls"] = toolCalls
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": msg, "done": true, "done_reason": "stop",
				"prompt_eval_count": 10, "eval_count": 4,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func jsonQuoteStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func putLLMConfigV2(t *testing.T, apiURL, modelURL string) {
	t.Helper()
	if err := putLLMConfigForTest(apiURL, modelURL, map[string]bool{
		"triage": false, "scraper": false, "report": false,
		"plan": false, "embeddings": false, "payloads": false, "agent": true,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestV2RunLifecycle(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>v2run</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	// Planner script (wakes: initial, recon completion, exploit completion):
	// add recon → add exploit → finish. The ModuleWorker's ladder emits no
	// planner wakes mid-run, so there are no noop turns to script.
	model := fakeOllamaV2(t,
		[]string{
			`{"action":"add_intents","intents":[{"kind":"recon","objective":"map the attack surface"}],"reason":"start"}`,
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove impact"}],"reason":"recon done"}`,
			`{"action":"finish","reason":"goal proved"}`,
		},
		[]llm.ChatReply{
			{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
				Args: json.RawMessage(`{"title":"Recon-confirmed exposure","severity":"medium","description":"found via v2"}`)}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
				Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
			{Content: "(no more)", FinishReason: llm.FinishStop},
		})

	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2run.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-v2run", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	// Start.
	body, _ := json.Marshal(map[string]any{"planner": "llm"})
	resp, err := http.Post(api.URL+"/api/v2/tasks/task-v2run/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Duplicate start while running → 409.
	resp, err = http.Post(api.URL+"/api/v2/tasks/task-v2run/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate start should 409, got %d", resp.StatusCode)
	}

	// Wait for the run to finish (bounded).
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = http.Get(api.URL + "/api/v2/tasks/task-v2run/run")
		if err != nil {
			t.Fatal(err)
		}
		var job struct {
			State    string `json:"state"`
			Terminal string `json:"terminal"`
			Error    string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&job)
		resp.Body.Close()
		if job.State == "done" || job.State == "error" || job.State == "cancelled" {
			if job.State != "done" {
				t.Fatalf("run ended %q error=%q", job.State, job.Error)
			}
			t.Logf("run done terminal=%q", job.Terminal)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The campaign's outputs are in the shared store.
	finds, ferr := st.ListFindings("task-v2run")
	if ferr != nil || len(finds) == 0 {
		t.Fatalf("findings: %v %d", ferr, len(finds))
	}
	if finds[0].Module != "exploiter" || finds[0].Verdict != "suspected" {
		t.Fatalf("finding grade: %+v", finds[0])
	}
}

// TestV2RunResolvesTargetFromGraphTask pins the console "Run" flow end to
// end: a task queued via POST /api/v2/tasks lives only in the engine graph
// (no scan row yet), and starting its campaign with an EMPTY body must
// resolve target/goal from that task row — never 400 with "no target".
func TestV2RunResolvesTargetFromGraphTask(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>graphrun</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := fakeOllamaV2(t, nil, nil) // heuristic planner: no model turns needed
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2graphrun.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, _, _, _ := newV2Server(t)
	srv.Store = st
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": target.URL, "goal": "prove exposure", "mode": "safe"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("queue = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)

	// Empty body except planner/budget: the endpoint must find the target.
	body, _ := json.Marshal(map[string]any{"planner": "heuristic", "budget": 1000})
	resp, err := http.Post(api.URL+"/api/v2/tasks/"+id+"/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("run = %d, want 202 (target must resolve from the graph task)", resp.StatusCode)
	}

	// The job carries the resolved target; the campaign finishes fast on the
	// tiny budget (the point here is resolution, not exploitation).
	var job struct {
		State  string `json:"state"`
		Target string `json:"target"`
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		r2, err := http.Get(api.URL + "/api/v2/tasks/" + id + "/run")
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(r2.Body).Decode(&job)
		r2.Body.Close()
		if job.State == "done" || job.State == "error" || job.State == "cancelled" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job.Target != target.URL {
		t.Fatalf("resolved target = %q, want %q", job.Target, target.URL)
	}
	if job.State != "done" {
		t.Fatalf("run state = %q, want done", job.State)
	}
}

func TestV2RunStopWithoutRun(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2stop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/v2/tasks/nothing/run/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stop without a run should 409, got %d", resp.StatusCode)
	}
}
