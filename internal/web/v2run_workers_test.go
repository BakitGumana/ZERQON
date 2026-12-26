package web

// The campaign team size is fixed at orchestrator.CampaignWorkers (five
// leased worker loops). The old `workers` run-body field is ignored: a
// body that still sends it gets the same fixed team, and the job snapshot
// reports the size the campaign actually runs with.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestV2RunWorkersFixedAtFive(t *testing.T) {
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

	// A body still carrying the retired fields must not change anything: the
	// planner is AI-only and the team is fixed; both are ignored, not
	// honored.
	body, _ := json.Marshal(map[string]any{"planner": "heuristic", "workers": 99})
	resp, err := http.Post(api.URL+"/api/v2/tasks/task-workers/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var job struct {
		TaskID  string `json:"task_id"`
		State   string `json:"state"`
		Workers int    `json:"workers"`
	}
	err = json.NewDecoder(resp.Body).Decode(&job)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start status = %d", resp.StatusCode)
	}
	if job.Workers != orchestrator.CampaignWorkers {
		t.Fatalf("job.workers = %d, want the fixed CampaignWorkers = %d", job.Workers, orchestrator.CampaignWorkers)
	}

	// Stop and wait for the job to leave queued/running before finishing.
	stop, err := http.Post(api.URL+"/api/v2/tasks/task-workers/run/stop", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	stop.Body.Close()
	deadline := time.Now().Add(30 * time.Second)
	for {
		r, rerr := http.Get(api.URL + "/api/v2/tasks/task-workers/run")
		if rerr != nil {
			t.Fatal(rerr)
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
			t.Fatalf("run did not stop (state=%s)", cur.State)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
