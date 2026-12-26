package web

// Campaign team size: the run body's `workers` field is the operator's
// requested worker-loop count (1..4, default 2) and the server clamps it
// before it reaches the engine. The job snapshot reports the clamped value.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestClampCampaignWorkers(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{0, 2},  // omitted = default 2
		{-5, 1}, // below floor clamps up
		{1, 1},
		{3, 3},
		{4, 4},
		{5, 4}, // above ceiling clamps down
		{99, 4},
	}
	for _, tc := range cases {
		if got := clampCampaignWorkers(tc.in); got != tc.want {
			t.Errorf("clampCampaignWorkers(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestV2RunWorkersClampedInStartBody(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>workers</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	model := fakeOllamaV2(t, nil, nil)
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2workers.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-workers", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"above ceiling clamps to 4", map[string]any{"planner": "heuristic", "workers": 99}, 4},
		{"omitted defaults to 2", map[string]any{"planner": "heuristic"}, 2},
		{"below floor clamps to 1", map[string]any{"planner": "heuristic", "workers": -3}, 1},
	}
	for _, tc := range cases {
		body, _ := json.Marshal(tc.body)
		resp, err := http.Post(api.URL+"/api/v2/tasks/task-workers/run", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("%s: start: %v", tc.name, err)
		}
		var job struct {
			TaskID  string `json:"task_id"`
			State   string `json:"state"`
			Workers int    `json:"workers"`
		}
		err = json.NewDecoder(resp.Body).Decode(&job)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s: start status = %d", tc.name, resp.StatusCode)
		}
		if job.Workers != tc.want {
			t.Fatalf("%s: job.workers = %d, want %d", tc.name, job.Workers, tc.want)
		}
		// Stop and wait for the job to leave queued/running before the next
		// start (duplicate start fires 409 while active).
		stop, err := http.Post(api.URL+"/api/v2/tasks/task-workers/run/stop", "application/json", nil)
		if err != nil {
			t.Fatalf("%s: stop: %v", tc.name, err)
		}
		stop.Body.Close()
		deadline := time.Now().Add(30 * time.Second)
		for {
			r, rerr := http.Get(api.URL + "/api/v2/tasks/task-workers/run")
			if rerr != nil {
				t.Fatalf("%s: poll: %v", tc.name, rerr)
			}
			var cur struct {
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&cur)
			r.Body.Close()
			if cur.State != "queued" && cur.State != "running" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: run did not stop (state=%s)", tc.name, cur.State)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}
