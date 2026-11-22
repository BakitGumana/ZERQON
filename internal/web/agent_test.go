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

func TestAgentWriteRunApprovalFlow(t *testing.T) {
	// the scan's target must match the model's proposed URLs — the
	// dispatcher refuses anything else before the approval gate is reached
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"created":true}`))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	model := fakeOllama(t, `{"url":"`+target.URL+`/api/item","method":"POST","body":"value=probe","why":"confirm the write","expect":"201"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-write-test", Target: target.URL, Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-write-test"

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": false, "agent": true}); err != nil {
		t.Fatal(err)
	}

	// wrong typed phrase → 403
	body, _ := json.Marshal(map[string]any{"permission": true, "max_steps": 1, "allow_writes": true, "confirm": "yes sure"})
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("writes with wrong phrase should 403, got %d", resp.StatusCode)
	}

	// correct phrase + approve-each → the run pauses on the pending POST
	body, _ = json.Marshal(map[string]any{"permission": true, "max_steps": 1, "allow_writes": true, "confirm": "I have permission", "approve_each": true})
	resp, err = http.Post(api.URL+"/api/scans/"+scanID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// wait for the pending probe
	deadline := time.Now().Add(15 * time.Second)
	var pending map[string]any
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/agent")
		var parsed struct {
			Pending *map[string]any `json:"pending"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if parsed.Pending != nil {
			pending = *parsed.Pending
			break
		}
	}
	if pending == nil {
		t.Fatal("write probe never surfaced for approval")
	}
	if pending["method"] != "POST" {
		t.Fatalf("pending should be the POST probe: %v", pending)
	}

	// approve it
	dec, _ := json.Marshal(map[string]any{"approve": true})
	resp, err = http.Post(api.URL+"/api/scans/"+scanID+"/agent/approve", "application/json", bytes.NewReader(dec))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// the run finishes; the transcript records the approved POST with 201
	deadline = time.Now().Add(15 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/agent")
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
			Log []struct {
				Method string `json:"method"`
				Status int    `json:"status"`
			} `json:"log"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if parsed.Job != nil && parsed.Job.State != "queued" && parsed.Job.State != "running" {
			state = parsed.Job.State
			if len(parsed.Log) != 1 || parsed.Log[0].Method != "POST" || parsed.Log[0].Status != 201 {
				t.Fatalf("approved write must be sent and logged: %+v", parsed.Log)
			}
			break
		}
	}
	if state != "done" {
		t.Fatalf("run should complete as done, got %q", state)
	}

	// approving again with nothing pending → 409
	resp, err = http.Post(api.URL+"/api/scans/"+scanID+"/agent/approve", "application/json", bytes.NewReader(dec))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("approve with nothing pending should 409, got %d", resp.StatusCode)
	}
}
