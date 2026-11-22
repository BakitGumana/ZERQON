package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// seedAnnotateScrape creates one scrape with a page, a bundle and an API path.
func seedAnnotateScrape(t *testing.T, st *storage.Store) string {
	t.Helper()
	const id = "scrape-web-ai"
	if err := st.CreateScrape(id, "", "https://shop.lab.local", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(id, `https://shop.lab.local/admin`, `{"url":"https://shop.lab.local/admin","kind":"content","code":200,"title":"Admin panel"}`, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(id, `https://shop.lab.local/logo.png`, `{"url":"https://shop.lab.local/logo.png","kind":"asset","code":200}`, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem(id, "bundle", `https://shop.lab.local/js/app.js`, []byte(`{"url":"https://shop.lab.local/js/app.js","size":10,"secrets":[{"value":"AIzaX","kind":"Google API key"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem(id, "apipath", `/api/v2/users`, []byte(`{"path":"/api/v2/users","code":200,"anon":"200-data"}`)); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestScrapeAnnotateEndpoints(t *testing.T) {
	model := fakeOllama(t, `{"label":"user admin area","summary":"Manages accounts and roles.","interest":5}`)
	defer model.Close()
	// keep every config write inside the test's temp dir
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape-ai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scrapeID := seedAnnotateScrape(t, st)

	// local AI disabled: 409 with an honest message
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	resp, err := http.Post(api.URL+"/api/scrapes/"+scrapeID+"/annotate", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("disabled AI should 409, got %d", resp.StatusCode)
	}

	// enable AI with the scraper feature through the PUT endpoint itself
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": true, "report": false, "plan": false, "embeddings": false}); err != nil {
		t.Fatal(err)
	}

	resp, err = http.Post(api.URL+"/api/scrapes/"+scrapeID+"/annotate", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("annotate should 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// poll until annotations exist (asset page must be skipped)
	deadline := time.Now().Add(15 * time.Second)
	annCount := 0
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, err := http.Get(api.URL + "/api/scrapes/" + scrapeID + "/annotations")
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
			Annotations []map[string]any `json:"annotations"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		annCount = len(parsed.Annotations)
		if annCount > 0 && (parsed.Job == nil || (parsed.Job.State != "queued" && parsed.Job.State != "running")) {
			for _, a := range parsed.Annotations {
				ref, _ := a["ref"].(string)
				if ref == "https://shop.lab.local/logo.png" {
					t.Fatal("asset page must not be annotated")
				}
				if a["interest"].(float64) != 5 {
					t.Fatalf("bad interest: %v", a)
				}
			}
			break
		}
	}
	if annCount == 0 {
		t.Fatal("annotation pass never stored rows")
	}

	// clear: rows go, scrape survives
	del, err := doDelete(api.URL + "/api/scrapes/" + scrapeID + "/annotations")
	if err != nil {
		t.Fatal(err)
	}
	defer del.Body.Close()
	if del.StatusCode != http.StatusOK {
		t.Fatalf("clear should 200, got %d", del.StatusCode)
	}
	r, err := http.Get(api.URL + "/api/scrapes/" + scrapeID + "/annotations")
	if err != nil {
		t.Fatal(err)
	}
	var after struct {
		Annotations []map[string]any `json:"annotations"`
	}
	_ = json.NewDecoder(r.Body).Decode(&after)
	r.Body.Close()
	if len(after.Annotations) != 0 {
		t.Fatalf("annotations should be gone: %d", len(after.Annotations))
	}
	if _, err := st.GetScrape(scrapeID); err != nil {
		t.Fatalf("scrape must survive: %v", err)
	}
}

// putLLMConfigForTest writes a local-AI config through the API (the config
// file lives in the test's temp dir via ZERQON_LLM_CONFIG).
func putLLMConfigForTest(apiURL, modelURL string, features map[string]bool) error {
	body := map[string]any{
		"enabled":                true,
		"provider":               "ollama",
		"base_url":               modelURL,
		"model":                  "test-model",
		"timeout_seconds":        30,
		"max_tokens":             512,
		"budget_tokens_per_scan": 100000,
		"redact":                 true,
		"features":               features,
	}
	data, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPut, apiURL+"/api/llm", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("PUT /api/llm status " + resp.Status)
	}
	return nil
}

func TestScrapeSearchRequiresEmbeddings(t *testing.T) {
	// isolate from the machine's real llm.json, then enable AI without embeddings
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	t.Setenv("ZERQON_LLM_ENABLED", "1")

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape-ai.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scrapeID := seedAnnotateScrape(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	r, err := http.Get(api.URL + "/api/scrapes/" + scrapeID + "/search?q=admin")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("search without embeddings should 409, got %d", r.StatusCode)
	}
}
