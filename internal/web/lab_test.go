package web

// The console's lab screen backend: start runs the SAME internal/lab
// harness the CLI drives over the operator's active profile chain; state
// streams per-run progress; stop cancels. The evaluation stays
// read-model: these endpoints never influence what a campaign does.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestLabEndpoints(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	// The active profile serves the whole campaign: goal decomposition,
	// planner decisions, worker turns. The reply is a finish so a run is
	// short; the lab scores honestly whatever the campaign recorded.
	profiles := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` +
			jsonQuoteV2(`{"action":"finish","reason":"goal proved"}`) +
			`},"done":true,"done_reason":"stop","prompt_eval_count":9,"eval_count":2}`))
	}))
	defer profiles.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "lab-seat", Target: "http://127.0.0.1:1/", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, "")
	srv.V2 = &V2Deps{LLM: storage.NewMemoryLLMProfiles()}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// The active profile rides the lab (the config llm.json stays absent).
	data, _ := json.Marshal(map[string]any{
		"name": "lab-model", "format": "ollama", "base_url": profiles.URL,
		"model": "lab-test-model", "priority": 1,
	})
	resp, err := http.Post(api.URL+"/api/v2/llm/profiles", "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create profile: %d", resp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if ar, err := http.Post(api.URL+"/api/v2/llm/profiles/"+created.ID+"/activate", "application/json", nil); err != nil || ar.StatusCode != http.StatusOK {
		t.Fatalf("activate: %v %s", err, ar.Status)
	} else {
		ar.Body.Close()
	}

	// State before any run: an empty snapshot, not an error.
	rs, err := http.Get(api.URL + "/api/v2/lab/state")
	if err != nil || rs.StatusCode != http.StatusOK {
		t.Fatalf("state: %v %s", err, rs.Status)
	}
	rs.Body.Close()

	// Start against the repo dev corpus (resolved from the repo root even
	// though tests run in internal/web).
	body, _ := json.Marshal(map[string]any{"corpus": "../../lab/cases/dev", "reps": 1})
	resp, err = http.Post(api.URL+"/api/v2/lab/start", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	var started struct {
		Running bool   `json:"running"`
		Total   int    `json:"total_runs"`
		Model   string `json:"model"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	if !started.Running || started.Total == 0 || started.Model != "lab-test-model" {
		t.Fatalf("start state wrong: %+v", started)
	}

	// A second start while running is refused.
	resp, err = http.Post(api.URL+"/api/v2/lab/start", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("concurrent start: %v %s", err, resp.Status)
	}
	resp.Body.Close()

	// Stop cancels; state lands in done with the stop recorded.
	resp, err = http.Post(api.URL+"/api/v2/lab/stop", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("stop: %v %s", err, resp.Status)
	}
	resp.Body.Close()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		rs, err = http.Get(api.URL + "/api/v2/lab/state")
		if err != nil {
			t.Fatal(err)
		}
		var st struct {
			Running bool   `json:"running"`
			Done    bool   `json:"done"`
			Error   string `json:"error"`
		}
		_ = json.NewDecoder(rs.Body).Decode(&st)
		rs.Body.Close()
		if !st.Running && st.Done {
			if st.Error == "" {
				t.Fatal("a stopped run must record why it stopped")
			}
			return
		}
	}
	t.Fatal("the lab run never stopped")
}

func TestLabStartRejectsBadCorpus(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "lab.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]any{"corpus": t.TempDir(), "reps": 1})
	resp, err := http.Post(api.URL+"/api/v2/lab/start", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// No usable model configured either way - the corpus check fires first.
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusConflict {
		t.Fatalf("bad corpus: %d", resp.StatusCode)
	}
}

var _ = atomic.Int32{} // keep the atomic import honest if the test shrinks
