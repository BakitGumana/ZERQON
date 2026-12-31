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

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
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
	// Unit tests carry no docker daemon: name the dev posture explicitly
	// (the enforced egress default now fails closed without a boundary).
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>v2run</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	// Planner script (wakes: initial, recon completion, exploit completion):
	// add recon → add exploit → finish. The ModuleWorker's ladder emits no
	// planner wakes mid-run, so there are no noop turns to script.
	model := fakeOllamaV2(t,
		[]string{
			`{"goals":[{"title":"Map the attack surface","body":"the recon inventory is recorded"}]}`,
			`{"action":"add_intents","intents":[{"kind":"recon","objective":"map the attack surface","approach":"run the passive recon ladder","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"start"}`,
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove impact","approach":"probe the discovered routes","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"recon done"}`,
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

	// Start (planner is not a choice: console campaigns are AI-planned).
	body, _ := json.Marshal(map[string]any{})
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

	// Wait for the run to finish (bounded): the recon ladder alone makes
	// ~140 requests against the local fixture, which takes over 100s on a
	// loaded dev machine - the deadline must cover it.
	deadline := time.Now().Add(240 * time.Second)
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

	// The campaign's outputs are in the shared store. The module ladder
	// runs its MinMode(Safe) checks since the mode-gate fix, so its own
	// findings may precede the exploiter's - the exploiter finding is what
	// this test pins.
	finds, ferr := st.ListFindings("task-v2run")
	if ferr != nil || len(finds) == 0 {
		t.Fatalf("findings: %v %d", ferr, len(finds))
	}
	var exploiterFinding bool
	for _, f := range finds {
		if f.Module == "exploiter" && f.Verdict == "suspected" {
			exploiterFinding = true
		}
	}
	if !exploiterFinding {
		t.Fatalf("exploiter finding missing among %d: %+v", len(finds), finds)
	}
}

// TestV2RunResolvesTargetFromGraphTask pins the console "Run" flow end to
// end: a task queued via POST /api/v2/tasks lives only in the engine graph
// (no scan row yet), and starting its campaign with an EMPTY body must
// resolve target/goal from that task row - never 400 with "no target".
func TestV2RunResolvesTargetFromGraphTask(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open") // no docker in unit tests; see TestV2RunLifecycle
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>graphrun</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := fakeOllamaV2(t, nil, nil) // AI planner: noop replies fall back to the ladder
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

	// Empty body except the budget/writes toggle: the endpoint must find
	// the target and echo the run-form choice on the job.
	body, _ := json.Marshal(map[string]any{"budget": 1000, "allow_writes": true})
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
		State       string `json:"state"`
		Target      string `json:"target"`
		AllowWrites bool   `json:"allow_writes"`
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
	if !job.AllowWrites {
		t.Fatal("run body allow_writes=true was not echoed on the job")
	}
	if job.State != "done" {
		t.Fatalf("run state = %q, want done", job.State)
	}
}

// TestV2RunLoopDeadEndsReplanAutonomously walks the loop guard end to end:
// a pass that repeats one call dead-ends as a FAILED intent (journaled), the
// planner - never the operator - re-plans the SAME objective with a NEW
// approach (the dedupe contract), the refused call trips the guard again on
// the second insistence, and the planner finishes honestly. The run never
// reports paused and no skip endpoint exists to call.
func TestV2RunLoopDeadEndsReplanAutonomously(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open") // no docker in unit tests; see TestV2RunLifecycle
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>loopguard</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := fakeOllamaV2(t,
		[]string{
			`{"goals":[{"title":"Prove exposure","body":"a verified finding proves it"}]}`,
			// An exploit-kind intent reaches the exploiter worker (recon
			// kinds ride the deterministic module ladder and never see the
			// tool loop).
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove exposure","approach":"probe the root directly","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"start"}`,
			// The AI-only replan: same objective, NEW approach - the dedupe
			// contract's whole point. A repeat would be dropped.
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove exposure","approach":"pivot through the api","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"the first approach dead-ended"}`,
			// The first finish is bounced (open frontier cells from the two
			// dead-ended passes); the model consciously repeats it with
			// accept - the documented contract.
			`{"action":"finish","reason":"unreachable"}`,
			`{"action":"finish","reason":"unreachable","accept":true}`,
		},
		[]llm.ChatReply{
			// The same identical probe every turn: five entries cover pass 1
			// (three identical results trip the repeat guard) and pass 2
			// (the refused call trips the failure guard on the second
			// insistence). Each entry gets its own id so the transcript's
			// tool-call ids stay unique.
			repeatProbe(target.URL, "e1"),
			repeatProbe(target.URL, "e2"),
			repeatProbe(target.URL, "e3"),
			repeatProbe(target.URL, "e4"),
			repeatProbe(target.URL, "e5"),
		})
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	srv, _, _, _ := newV2Server(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2loop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv.Store = st // BuildRuntime wires its findings store from here
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/tasks",
		map[string]string{"target": target.URL, "goal": "prove exposure", "mode": "safe"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("queue = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)

	resp, err := http.Post(api.URL+"/api/v2/tasks/"+id+"/run", "application/json",
		strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("run = %d, want 202", resp.StatusCode)
	}

	type runView struct {
		State    string `json:"state"`
		Paused   bool   `json:"paused"`
		Error    string `json:"error"`
		Terminal string `json:"terminal"`
	}
	getRun := func() runView {
		t.Helper()
		r, err := http.Get(api.URL + "/api/v2/tasks/" + id + "/run")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var job runView
		_ = json.NewDecoder(r.Body).Decode(&job)
		return job
	}
	waitFor := func(desc string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			if ok() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s (run=%+v)", desc, getRun())
	}

	// The campaign runs straight through both dead ends: the first pass
	// trips the repeat guard, the planner re-plans with a new approach, the
	// second pass trips the failure guard on the refused call, and the
	// planner finishes. No operator action, no pause, ever.
	waitFor("the campaign to finish on its own", func() bool {
		job := getRun()
		return job.State == "done" || job.State == "error" || job.State == "cancelled"
	})
	job := getRun()
	if job.Paused {
		t.Fatal("the run reported paused: a loop-guard dead end must never hold the campaign")
	}
	if job.State != "done" {
		t.Fatalf("run state = %q (error=%q terminal=%q), want done", job.State, job.Error, job.Terminal)
	}

	// Both dead ends are journaled with their verdicts.
	events := loopPauseEvents(t, srv, id)
	if len(events) != 2 {
		t.Fatalf("loop_pause events = %d, want 2 (one per dead-ended pass)", len(events))
	}
	for _, ev := range events {
		if ev["tool"] != "http_probe" || ev["fingerprint"] == "" || ev["intent_id"] == "" {
			t.Fatalf("verdict payload: %+v", ev)
		}
	}

	// Resume on a finished campaign CONTINUES it: a fresh launch on the
	// same task, from the recorded goals/findings - not a 409 dead end.
	resp, err = http.Post(api.URL+"/api/v2/tasks/"+id+"/resume", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("resume of a finished campaign = %d, want 202 (continue from recorded state)", resp.StatusCode)
	}
}

// repeatProbe is one scripted model turn: probe the target's root again.
func repeatProbe(target, id string) llm.ChatReply {
	return llm.ChatReply{
		ToolCalls: []llm.ToolCall{{ID: id, Name: "http_probe",
			Args: json.RawMessage(`{"url":"` + target + `/","command":["curl","-sS","` + target + `/"]}`)}},
		FinishReason: llm.FinishToolCalls,
	}
}

// loopPauseEvents reads the task's loop_pause verdicts from the events feed.
func loopPauseEvents(t *testing.T, srv *Server, id string) []map[string]any {
	t.Helper()
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/events", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("events = %d", res.StatusCode)
	}
	raw, _ := out["events"].([]any)
	var hits []map[string]any
	for _, e := range raw {
		m, ok := e.(map[string]any)
		if !ok || m["kind"] != "loop_pause" {
			continue
		}
		payload, _ := m["payload"].(map[string]any)
		hits = append(hits, payload)
	}
	return hits
}

// TestV2RunTurboSwitch flips the live switch while a campaign runs: the run
// view reports the state, and a finished run has nothing to flip.
func TestV2RunTurboSwitch(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open") // no docker in unit tests; see TestV2RunLifecycle
	// A slow target stretches pass 1 (the loop guard needs three identical
	// probes to trip), so the flip below lands inside a live campaign
	// deterministically - a dead end no longer pauses anything.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		_, _ = w.Write([]byte(`<html><head><title>turbo</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := fakeOllamaV2(t,
		[]string{
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove exposure"}],"reason":"start"}`,
			// The dead end reaches the planner, which finishes honestly - a
			// noop on an empty queue would park the event-driven campaign.
			`{"action":"finish","reason":"unreachable"}`,
		},
		[]llm.ChatReply{
			// A rut: three identical probes trip the repeat guard and end
			// the pass as a dead end the planner decides on.
			repeatProbe(target.URL, "e1"),
			repeatProbe(target.URL, "e2"),
			repeatProbe(target.URL, "e3"),
			repeatProbe(target.URL, "e4"),
			repeatProbe(target.URL, "e5"),
		})
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	srv, _, _, _ := newV2Server(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2turbo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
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

	resp, err := http.Post(api.URL+"/api/v2/tasks/"+id+"/run", "application/json",
		strings.NewReader(`{"turbo":true}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// The flip window is the live campaign itself: pass 1 runs for seconds
	// against the slow target, so the retry loop below lands inside it.
	deadline := time.Now().Add(60 * time.Second)

	// The switch flips and the answer reports the new state.
	seen := false
	for time.Now().Before(deadline) {
		r2, err := http.Post(api.URL+"/api/v2/tasks/"+id+"/turbo", "application/json", strings.NewReader(`{"enabled":false}`))
		if err != nil {
			t.Fatal(err)
		}
		body := bodyString(t, r2.Body)
		if r2.StatusCode == http.StatusOK {
			seen = true
			if !strings.Contains(body, `"turbo":false`) {
				t.Fatalf("turbo flip body: %s", body)
			}
			break
		}
		// 409 before the job registers or after it finishes; retry briefly.
		if r2.StatusCode != http.StatusConflict {
			t.Fatalf("turbo flip = %d %s", r2.StatusCode, body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seen {
		rDbg, _ := http.Get(api.URL + "/api/v2/tasks/" + id + "/run")
		t.Fatalf("never caught the run live to flip the switch (run=%s)", bodyString(t, rDbg.Body))
	}

	// The dead ends close the campaign on their own, then the switch refuses.
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		r3, err := http.Get(api.URL + "/api/v2/tasks/" + id + "/run")
		if err != nil {
			t.Fatal(err)
		}
		job := bodyString(t, r3.Body)
		if strings.Contains(job, `"state":"done"`) || strings.Contains(job, `"state":"error"`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	r4, err := http.Post(api.URL+"/api/v2/tasks/"+id+"/turbo", "application/json", strings.NewReader(`{"enabled":true}`))
	if err != nil {
		t.Fatal(err)
	}
	r4.Body.Close()
	if r4.StatusCode != http.StatusConflict {
		t.Fatalf("turbo flip after finish = %d, want 409", r4.StatusCode)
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

// The console's scan Stop reaches a campaign through the scan row that shares
// its id: it must cancel the campaign, never just relabel the row.
func TestScanStopCancelsActiveV2Run(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2scanstop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "campaign", Target: "https://portal.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "")
	cancelled := false
	srv.v2Runs = map[string]*v2RunJob{
		"campaign": {TaskID: "campaign", State: "running", cancel: func() { cancelled = true }},
	}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/scans/campaign/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || !cancelled {
		t.Fatalf("scan stop: status %d, campaign cancelled %v", resp.StatusCode, cancelled)
	}
	// The run's own completion closes the row; Stop must not do it early.
	row, err := st.GetScan("campaign")
	if err != nil || row == nil || row.Status != "running" {
		t.Fatalf("row relabelled before the campaign ended: %+v (%v)", row, err)
	}
}
