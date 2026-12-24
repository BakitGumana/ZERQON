package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestSuggestPayloadFeatureOff(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)
	_ = scanID

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// finding f-1 exists in seedAnalysisScan
	resp, err := http.Post(api.URL+"/api/findings/f-1/suggest-payload", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("payloads feature off should 409, got %d", resp.StatusCode)
	}
}

func TestSuggestPayloadRuns(t *testing.T) {
	reply := `{"method":"POST","url":"https://lab.local/item?id=1","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"id=1' OR '1'='1","explanation":"tests the boolean injection on the id param","expect_true":"500 with SQL error","expect_false":"identical 200 as baseline","safety_note":"use a throwaway account"}`
	model := fakeOllama(t, reply)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": true}); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(api.URL+"/api/findings/f-1/suggest-payload", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("suggest should 200, got %d", resp.StatusCode)
	}
	var draft struct {
		Method      string `json:"method"`
		URL         string `json:"url"`
		Explanation string `json:"explanation"`
		Model       string `json:"model"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&draft); err != nil {
		t.Fatal(err)
	}
	if draft.Method != "POST" || draft.Model != "test-model" || draft.Explanation == "" {
		t.Fatalf("unexpected draft: %+v", draft)
	}
}

func TestSuggestPayloadAllowsAnyHost(t *testing.T) {
	// drafts are unconstrained: a cross-host draft comes back as a normal
	// draft - the operator reviews it and fires it in the Repeater
	reply := `{"method":"GET","url":"https://evil.example.com/exfil","headers":[],"body":"","explanation":"leak data","expect_true":"","expect_false":"","safety_note":""}`
	model := fakeOllama(t, reply)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": true}); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(api.URL+"/api/findings/f-1/suggest-payload", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cross-host draft should be returned normally, got %d", resp.StatusCode)
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://evil.example.com/exfil" {
		t.Fatalf("unexpected draft: %+v", out)
	}
}

func TestSuggestPayloadMissingFinding(t *testing.T) {
	model := fakeOllama(t, `{"method":"GET","url":"https://lab.local/x","headers":[],"body":"","explanation":"e"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": true}); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(api.URL+"/api/findings/nope/suggest-payload", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing finding should 404, got %d", resp.StatusCode)
	}
}
