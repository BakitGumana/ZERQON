package web

// The autonomous engine must run on the model the operator STARRED in the
// profile registry, not on the stale single-model Local AI config. The live
// bug: the 9b was the active profile, every autonomous run still served the
// 4b because launchV2Run read llm.json and never looked at the registry.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestV2RunUsesActiveProfileNotLLMConfig(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open") // no docker in unit tests; see TestV2RunLifecycle
	// The model llm.json points at: if the engine ever calls it, the profile
	// chain is not authoritative and this test fails.
	var configHits int32
	configModel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&configHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"{\"action\":\"noop\"}"},"done":true}`))
	}))
	defer configModel.Close()

	// The starred 9b profile serves the planner (strict JSON) and finishes
	// the campaign in one turn.
	var nineBHits int32
	var nineBModels []string
	nineB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&nineBHits, 1)
		var body struct {
			Model    string `json:"model"`
			Format   string `json:"format"`
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		nineBModels = append(nineBModels, body.Model)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` +
			jsonQuoteV2(`{"action":"finish","reason":"model chain proven"}`) +
			`},"done":true,"done_reason":"stop","prompt_eval_count":9,"eval_count":2}`))
	}))
	defer nineB.Close()

	t.Setenv("ZERQON_LLM_CONFIG", t.TempDir()+"/llm.json")
	st, err := storage.OpenFile(t.TempDir() + "/modelchain.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-model-chain", Target: "http://127.0.0.1:1/", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "")
	srv.V2 = &V2Deps{LLM: storage.NewMemoryLLMProfiles()}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// The Local AI config still points somewhere: with the profiles registry
	// populated it must be ignored.
	if err := putLLMConfigForTest(api.URL, configModel.URL, map[string]bool{"agent": true}); err != nil {
		t.Fatal(err)
	}

	// Two profiles: the old 4b (priority 1) and the starred 9b.
	for _, p := range []struct {
		name, model, base string
		priority          int
	}{
		{name: "old-4b", model: "test-4b", base: configModel.URL, priority: 1},
		{name: "new-9b", model: "test-9b", base: nineB.URL, priority: 4},
	} {
		data, _ := json.Marshal(map[string]any{
			"name": p.name, "format": "ollama", "base_url": p.base,
			"model": p.model, "priority": p.priority,
		})
		resp, err := http.Post(api.URL+"/api/v2/llm/profiles", "application/json", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create profile %s: %d", p.name, resp.StatusCode)
		}
		var created struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&created)
		resp.Body.Close()
		if p.name == "new-9b" {
			ar, err := http.Post(api.URL+"/api/v2/llm/profiles/"+created.ID+"/activate", "application/json", nil)
			if err != nil || ar.StatusCode != http.StatusOK {
				t.Fatalf("activate 9b: %v %s", err, ar.Status)
			}
			ar.Body.Close()
		}
	}

	resp, err := http.Post(api.URL+"/api/v2/tasks/task-model-chain/run", "application/json",
		bytes.NewReader([]byte(`{"planner":"llm"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	resp.Body.Close()

	deadline := time.Now().Add(60 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		r2, gerr := http.Get(api.URL + "/api/v2/tasks/task-model-chain/run")
		if gerr != nil {
			t.Fatal(gerr)
		}
		var job struct {
			State string `json:"state"`
			Error string `json:"error"`
		}
		_ = json.NewDecoder(r2.Body).Decode(&job)
		r2.Body.Close()
		state = job.State
		if state == "done" || state == "error" || state == "cancelled" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if state != "done" {
		t.Fatalf("run ended %q (want done)", state)
	}
	// The starred profile served the engine...
	if atomic.LoadInt32(&nineBHits) == 0 {
		t.Fatal("the active 9b profile was never called")
	}
	for _, m := range nineBModels {
		if m != "test-9b" {
			t.Fatalf("engine called model %q, want test-9b", m)
		}
	}
	// ...and the llm.json model was never consulted.
	if n := atomic.LoadInt32(&configHits); n != 0 {
		t.Fatalf("the Local AI config model was called %d times; the profile registry must be authoritative", n)
	}
	// The usage ledger records who served (role "v2").
	r3, err := http.Get(api.URL + "/api/v2/llm/usage?limit=50")
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Body.Close()
	var rows []struct {
		Role  string `json:"role"`
		Model string `json:"model"`
	}
	_ = json.NewDecoder(r3.Body).Decode(&rows)
	served := false
	for _, row := range rows {
		if row.Role == "v2" && row.Model == "test-9b" {
			served = true
		}
	}
	if !served {
		t.Fatalf("usage ledger has no v2 row for test-9b: %+v", rows)
	}
}

func jsonQuoteV2(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
