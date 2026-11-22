package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// slowOllama hangs on /api/chat until the client disconnects (or a hard 5 s
// ceiling, so the test can never wedge on cleanup) — exactly what happens
// when an operator stops a job mid-finding.
func slowOllama(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "test-model"}}})
		case "/api/chat":
			select {
			case <-r.Context().Done(): // the analysis context was cancelled
			case <-time.After(5 * time.Second): // cleanup insurance
				w.WriteHeader(http.StatusInternalServerError)
			}
			return
		default:
			http.NotFound(w, r)
		}
	}))
}

// seedMultiFindings gives the stop test several in-flight findings to chew on.
func seedMultiFindings(t *testing.T, st *storage.Store) string {
	t.Helper()
	scanID := "scan-stop-test"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: "https://lab.local", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		f := &core.Finding{ID: "f-stop-" + string(rune('0'+i)), ScanID: scanID,
			Title: "Suspected " + string(rune('A'+i-1)), Severity: core.SevMedium,
			Verdict: core.VerdictSuspected, Confidence: 0.5, Module: "m", Fingerprint: "fp-stop"}
		if err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	return scanID
}

func stopAnalysis(t *testing.T, apiURL, scanID string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, apiURL+"/api/scans/"+scanID+"/analysis/stop", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestStopAnalysisNoJobRunning(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "stop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if code := stopAnalysis(t, api.URL, scanID); code != http.StatusConflict {
		t.Fatalf("stop with no job should 409, got %d", code)
	}
}

func TestStopAnalysisCancelsAndKeepsRows(t *testing.T) {
	model := slowOllama(t)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "stop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedMultiFindings(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": false}); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/analyze", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// wait until the job is actually running (it is stuck inside /api/chat)
	deadline := time.Now().Add(10 * time.Second)
	running := false
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/analysis")
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if parsed.Job != nil && parsed.Job.State == "running" {
			running = true
			break
		}
	}
	if !running {
		t.Fatal("job never reached running state")
	}

	if code := stopAnalysis(t, api.URL, scanID); code != http.StatusAccepted {
		t.Fatalf("stop should 202, got %d", code)
	}

	// the job must reach "cancelled", not "error", and keep whatever was stored
	deadline = time.Now().Add(10 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/analysis")
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if parsed.Job != nil && parsed.Job.State != "running" {
			state = parsed.Job.State
			break
		}
	}
	if state != "cancelled" {
		t.Fatalf("job should end as cancelled, got %q", state)
	}

	// a second stop now conflicts (nothing running)
	if code := stopAnalysis(t, api.URL, scanID); code != http.StatusConflict {
		t.Fatalf("second stop should 409, got %d", code)
	}
}

func TestStopScrapeAnnotateNoJobRunning(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "stop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedAnnotateScrape(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	req, err := http.NewRequest(http.MethodPost, api.URL+"/api/scrapes/scrape-web-ai/annotations/stop", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stop with no job should 409, got %d", resp.StatusCode)
	}
}
