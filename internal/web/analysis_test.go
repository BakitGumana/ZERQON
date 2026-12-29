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

// doDelete is the DELETE that net/http (surprisingly) lacks as a helper.
func doDelete(url string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// fakeOllama speaks just enough /api/chat for the analyst: one canned reply.
func fakeOllama(t *testing.T, reply string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "test-model"}}})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message":           map[string]string{"role": "assistant", "content": reply},
				"done":              true,
				"prompt_eval_count": 10,
				"eval_count":        5,
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

// seedAnalysisScan creates one completed scan with one suspected finding.
func seedAnalysisScan(t *testing.T, st *storage.Store) string {
	t.Helper()
	scanID := "scan-ai-test"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: "https://lab.local", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	f := &core.Finding{ID: "f-1", ScanID: scanID, Title: "SQLi suspected", Severity: core.SevHigh,
		Verdict: core.VerdictSuspected, Confidence: 0.62, Module: "sqli", Fingerprint: "fp-ai-1",
		Evidence: []core.Evidence{{Kind: "request", Content: "GET /item?id=1 HTTP/1.1"}}}
	if err := st.AddFinding(f); err != nil {
		t.Fatal(err)
	}
	return scanID
}

func TestAnalyzeRejectedWhenDisabled(t *testing.T) {
	// a real llm.json may exist on this machine (the console writes it);
	// tests must see a clean, disabled config, never the user's live one
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "ai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/analyze", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("disabled config should 409, got %d", resp.StatusCode)
	}
}

func TestAnalyzeRunsAndStoresRows(t *testing.T) {
	// a real llm.json may exist on this machine (the console writes it);
	// tests must see a clean config, never the user's live one - its
	// provider/format would send openai-shaped calls at the fake ollama
	// server and the analysis would 404.
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	model := fakeOllama(t, `{"assessment":"likely_real","priority":4,"confidence":0.7,"why":"payload-only error","next_checks":["boolean pairs"],"report_note":"confirm manually","evidence_refs":["request"]}`)
	defer model.Close()

	// env overlay (explicitly set for this test): enabled + pointing at the fake
	t.Setenv("ZERQON_LLM_ENABLED", "1")
	t.Setenv("ZERQON_LLM_URL", model.URL)
	t.Setenv("ZERQON_LLM_MODEL", "test-model")

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "ai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/analyze", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("analyze should 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// poll until the job leaves queued/running
	deadline := time.Now().Add(15 * time.Second)
	var job map[string]any
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, err := http.Get(api.URL + "/api/scans/" + scanID + "/analysis")
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Job      *map[string]any           `json:"job"`
			Analyses map[string]map[string]any `json:"analyses"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		job = nil
		if parsed.Job != nil {
			job = *parsed.Job
		}
		if len(parsed.Analyses) > 0 && (job == nil || (job["state"] != "queued" && job["state"] != "running")) {
			a := parsed.Analyses["f-1"]
			if a == nil {
				t.Fatal("analysis row missing for f-1")
			}
			if a["assessment"] != "likely_real" || a["model"] != "test-model" {
				t.Fatalf("unexpected analysis: %v", a)
			}
			return
		}
	}
	t.Fatalf("analysis did not finish in time: %v", job)
}

func TestClearAnalysisDeletesRowsOnly(t *testing.T) {
	// isolate the config like every fakeOllama test: never the live file
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	model := fakeOllama(t, `{"assessment":"likely_fp","priority":1,"confidence":0.6,"why":"baseline matches"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_ENABLED", "1")
	t.Setenv("ZERQON_LLM_URL", model.URL)
	t.Setenv("ZERQON_LLM_MODEL", "test-model")

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "ai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/analyze", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scans/" + scanID + "/analysis")
		var parsed struct {
			Analyses map[string]json.RawMessage `json:"analyses"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if len(parsed.Analyses) > 0 {
			break
		}
	}

	// clear: rows go, the finding stays
	del, err := doDelete(api.URL + "/api/scans/" + scanID + "/analysis")
	if err != nil {
		t.Fatal(err)
	}
	defer del.Body.Close()
	if del.StatusCode != http.StatusOK {
		t.Fatalf("clear should 200, got %d", del.StatusCode)
	}
	var cleared struct {
		Deleted int `json:"deleted"`
	}
	_ = json.NewDecoder(del.Body).Decode(&cleared)
	if cleared.Deleted != 1 {
		t.Fatalf("expected 1 deleted row, got %d", cleared.Deleted)
	}
	fs, err := st.ListFindings(scanID)
	if err != nil || len(fs) != 1 {
		t.Fatalf("finding must survive: %v %v", fs, err)
	}
	if fs[0].Analysis != nil {
		t.Fatalf("analysis should be gone: %+v", fs[0].Analysis)
	}
}
