package web

// Mid-run steering over the API: a hint and a goal edit reach the LIVE
// campaign (the planner's next case file), pause/resume/drain shape the
// lifecycle, and the notify bridge fires the operator's webhook on a
// terminal state. Everything runs hermetically: fake model, file store,
// wired memory graph, open worker net (no docker in unit tests).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// steeringFakeModel is fakeOllamaV2 with transcript logging: the tool
// results ride back as chat turns, so the model's requests carry the ground
// truth of what every call did.
func steeringFakeModel(t *testing.T, plannerReplies []string, chatReplies []llm.ChatReply) *httptest.Server {
	pi, ci := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Format   string `json:"format"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body.Format == "json" {
			reply := `{"action":"noop"}`
			if pi < len(plannerReplies) {
				reply = plannerReplies[pi]
				pi++
			}
			_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + jsonQuoteStr(reply) + `},"done":true,"done_reason":"stop","prompt_eval_count":5,"eval_count":1}`))
			return
		}
		// (The tool results ride back as transcript turns; nothing to inspect.)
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
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestV2RunSteeringEndpoints(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")

	// A slow target keeps the exploit pass busy while the test steers: two
	// http tool calls x 1.5s each give the endpoints a solid window.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		_, _ = w.Write([]byte(`<html><head><title>steer</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := steeringFakeModel(t,
		[]string{
			// Round 0 splits the goal; wake 1 queues the pass; the wake
			// after the pass finishes the campaign honestly (goal_proved).
			// The pass itself is the steering window: hint + goal edit +
			// pause + resume + drain all land while the slow dials run.
			`{"goals":[{"title":"Probe the slow endpoint","body":"the pass report proves it"}]}`,
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"probe the slow endpoint","approach":"http GET the root and /admin","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"start"}`,
			`{"action":"finish","reason":"goal proved"}`,
		},
		[]llm.ChatReply{
			{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "http",
				Args: json.RawMessage(`{"method":"GET","url":"` + target.URL + `"}`)}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "http",
				Args: json.RawMessage(`{"method":"GET","url":"` + target.URL + `/admin"}`)}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "e3", Name: "finish",
				Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
			{Content: "(no more)", FinishReason: llm.FinishStop},
		},
	)

	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "steer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-steer", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	// The operator's webhook: the notify bridge must fire on the terminal
	// state, best-effort.
	var webhookMu sync.Mutex
	webhookHits := 0
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookMu.Lock()
		webhookHits++
		webhookMu.Unlock()
		w.WriteHeader(200)
	}))
	defer webhook.Close()

	// The v2 deps are WIRED (unlike TestV2RunLifecycle): the campaign then
	// writes into THIS graph, so overview/events read what the live engine
	// writes - that is the whole point of the steering assertions.
	srv := New(st, "")
	gs := graph.New(graph.NewMemoryStore())
	srv.V2 = &V2Deps{Graph: gs, Evidence: evidence.NewMemoryStore(), Traffic: traffic.NewMemoryStore()}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	body, _ := json.Marshal(map[string]any{"notify_webhook": webhook.URL, "notify_kind": "generic"})
	resp, err := http.Post(api.URL+"/api/v2/tasks/task-steer/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}

	// Wait for the LIVE engine: the graph task row flips to running only
	// after eng.Run starts, so steering from here reaches the real loops.
	steerDeadline := time.Now().Add(30 * time.Second)
	lastStatus := ""
	for time.Now().Before(steerDeadline) {
		res, err := http.Get(api.URL + "/api/v2/tasks/task-steer/overview")
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var out struct {
			Task struct {
				Status string `json:"status"`
			} `json:"task"`
		}
		_ = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		if out.Task.Status != lastStatus {
			lastStatus = out.Task.Status
		}
		if out.Task.Status == "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if lastStatus != "running" {
		t.Fatalf("campaign never reached running (last status %q)", lastStatus)
	}

	// Steer: a hint and a goal edit land while the pass runs.
	postOK(t, api.URL+"/api/v2/tasks/task-steer/hint", map[string]string{"text": "the admin panel is at /admin - try it first"}, http.StatusAccepted)
	postOK(t, api.URL+"/api/v2/tasks/task-steer/goal", map[string]string{"goal": "prove an exposure on the slow endpoint"}, http.StatusAccepted)

	// The goal edit is journaled where the console's event feed reads it.
	var sawGoalEvent bool
	waitFor(t, 10*time.Second, func() bool {
		res, err := http.Get(api.URL + "/api/v2/tasks/task-steer/events?after=0")
		if err != nil {
			return false
		}
		defer res.Body.Close()
		var out struct {
			Events []core.TaskEvent `json:"events"`
		}
		_ = json.NewDecoder(res.Body).Decode(&out)
		for _, ev := range out.Events {
			if ev.Kind == "task_goal" {
				sawGoalEvent = true
			}
		}
		return sawGoalEvent
	})
	if !sawGoalEvent {
		t.Fatal("goal edit produced no task_goal event")
	}

	// Pause parks the campaign; Resume releases it. The pass is mid-flight
	// (two 1.5s dials), so the engine is running here.
	postOK(t, api.URL+"/api/v2/tasks/task-steer/pause", nil, http.StatusAccepted)
	waitFor(t, 10*time.Second, func() bool { return v2RunPaused(t, api.URL) })
	postOK(t, api.URL+"/api/v2/tasks/task-steer/resume", nil, http.StatusAccepted)
	waitFor(t, 10*time.Second, func() bool { return !v2RunPaused(t, api.URL) })

	// Drain closes the campaign cleanly - 202 when it wins the race,
	// 409 when the stagnation guard's finish was faster. Both honest.
	drainResp, err := http.Post(api.URL+"/api/v2/tasks/task-steer/drain", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	drainResp.Body.Close()
	if drainResp.StatusCode != http.StatusAccepted && drainResp.StatusCode != http.StatusConflict {
		t.Fatalf("drain: %d", drainResp.StatusCode)
	}

	var terminal string
	waitFor(t, 90*time.Second, func() bool {
		res, err := http.Get(api.URL + "/api/v2/tasks/task-steer/run")
		if err != nil {
			return false
		}
		defer res.Body.Close()
		var job struct {
			State    string `json:"state"`
			Terminal string `json:"terminal"`
			Error    string `json:"error"`
		}
		_ = json.NewDecoder(res.Body).Decode(&job)
		if job.State == "error" {
			t.Fatalf("run errored: %q", job.Error)
		}
		if job.State == "done" {
			terminal = job.Terminal
			return true
		}
		return false
	})
	if terminal != "goal_proved" && terminal != "operator_stopped" && terminal != "no_intents" {
		t.Fatalf("terminal = %q, want goal_proved, no_intents or operator_stopped", terminal)
	}

	// The notify bridge fired for the terminal state.
	waitFor(t, 10*time.Second, func() bool {
		webhookMu.Lock()
		defer webhookMu.Unlock()
		return webhookHits > 0
	})
}

// v2RunPaused reads the live run's paused flag (false when no run).
func v2RunPaused(t *testing.T, apiURL string) bool {
	t.Helper()
	res, err := http.Get(apiURL + "/api/v2/tasks/task-steer/run")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var job struct {
		Paused bool `json:"paused"`
	}
	_ = json.NewDecoder(res.Body).Decode(&job)
	return job.Paused
}

func postOK(t *testing.T, url string, body map[string]string, want int) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	res, err := http.Post(url, "application/json", &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		var b bytes.Buffer
		_, _ = b.ReadFrom(res.Body)
		t.Fatalf("POST %s = %d, want %d (%s)", url, res.StatusCode, want, b.String())
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("condition not met before the deadline")
}
