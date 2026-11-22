package web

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

func TestAgentFeatureOff(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]any{"permission": true, "max_steps": 2})
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("agent feature off should 409, got %d", resp.StatusCode)
	}
}

func TestAgentRequiresPermission(t *testing.T) {
	model := fakeOllama(t, `{"url":"https://lab.local/a","why":"w","expect":"x"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": false, "agent": true}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{"permission": false, "max_steps": 2})
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("agent without permission should 403, got %d", resp.StatusCode)
	}
}

func TestAgentRunLogsProbes(t *testing.T) {
	// a REAL reachable target: probes must hit it, not a dead domain (.local
	// DNS would stall the run for seconds per attempt)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer target.Close()

	model := fakeOllama(t, `{"url":"`+target.URL+`/probed","why":"explore a path","expect":"anything"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-agent-web", Target: target.URL, Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-agent-web"

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": false, "agent": true}); err != nil {
		t.Fatal(err)
	}

	// the model proposes the same in-scope URL each step; the real target
	// (https://lab.local) is unreachable, so probes are transport errors —
	// the loop still runs, logs everything, and finishes honestly.
	body, _ := json.Marshal(map[string]any{"permission": true, "max_steps": 2})
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("agent start should 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// poll until the run leaves queued/running
	deadline := time.Now().Add(30 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/agent")
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
			Log []map[string]any `json:"log"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if parsed.Job != nil && parsed.Job.State != "queued" && parsed.Job.State != "running" {
			state = parsed.Job.State
			if len(parsed.Log) < 2 {
				t.Fatalf("expected 2 transcript rows, got %d", len(parsed.Log))
			}
			first := parsed.Log[0]
			if first["method"] != "GET" || first["url"] != target.URL+"/probed" {
				t.Fatalf("bad transcript row: %v", first)
			}
			if int(first["status"].(float64)) != 200 {
				t.Fatalf("probe status should be 200: %v", first)
			}
			break
		}
	}
	if state == "" {
		t.Fatal("agent run never finished")
	}
}

func TestAgentStopNoRun(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	req, err := http.NewRequest(http.MethodPost, api.URL+"/api/scans/"+scanID+"/agent/stop", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stop with no run should 409, got %d", resp.StatusCode)
	}
}
