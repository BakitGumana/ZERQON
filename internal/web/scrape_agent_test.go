package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func seedCrawlWeb(t *testing.T, st *storage.Store, target string) string {
	t.Helper()
	const id = "scrape-crawl-web"
	if err := st.CreateScrape(id, "", target, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(id, target+"/", "content", 200, []byte(`{"url":"`+target+`/","kind":"content","title":"Home"}`), nil); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestScrapeCrawlAgentEndpoints(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("<html><title>p" + r.URL.Path + "</title></html>"))
	}))
	defer target.Close()

	model := fakeOllama(t, `{"url":"`+target.URL+`/found","why":"the seed links here","expect":"200"}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "crawl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scrapeID := seedCrawlWeb(t, st, target.URL)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// feature off → 409
	body, _ := json.Marshal(map[string]any{"permission": true, "max_steps": 2})
	resp, err := http.Post(api.URL+"/api/scrapes/"+scrapeID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("agent feature off should 409, got %d", resp.StatusCode)
	}

	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": true, "report": false, "plan": false, "embeddings": false, "payloads": false, "agent": true}); err != nil {
		t.Fatal(err)
	}

	// permission gate
	noPerm, _ := json.Marshal(map[string]any{"permission": false, "max_steps": 2})
	resp, err = http.Post(api.URL+"/api/scrapes/"+scrapeID+"/agent", "application/json", bytes.NewReader(noPerm))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("crawl without permission should 403, got %d", resp.StatusCode)
	}

	// run
	body, _ = json.Marshal(map[string]any{"permission": true, "max_steps": 1})
	resp, err = http.Post(api.URL+"/api/scrapes/"+scrapeID+"/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("crawl start should 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	deadline := time.Now().Add(30 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		r, _ := http.Get(api.URL + "/api/scrapes/" + scrapeID + "/agent")
		var parsed struct {
			Job *struct {
				State string `json:"state"`
			} `json:"job"`
			Log []struct {
				URL    string `json:"url"`
				Status int    `json:"status"`
			} `json:"log"`
		}
		_ = json.NewDecoder(r.Body).Decode(&parsed)
		r.Body.Close()
		if parsed.Job != nil && parsed.Job.State != "queued" && parsed.Job.State != "running" {
			state = parsed.Job.State
			if len(parsed.Log) != 1 || parsed.Log[0].URL != target.URL+"/found" || parsed.Log[0].Status != 200 {
				t.Fatalf("bad crawl transcript: %+v", parsed.Log)
			}
			break
		}
	}
	if state == "" {
		t.Fatal("crawl run never finished")
	}
	if hits != 1 {
		t.Fatalf("target should have been fetched once, saw %d", hits)
	}

	// the fetched page joined the dump
	pages, _ := st.ListScrapePages(scrapeID)
	if len(pages) != 2 {
		t.Fatalf("dump should have 2 pages, has %d", len(pages))
	}

	// stop with no run → 409
	req, _ := http.NewRequest(http.MethodPost, api.URL+"/api/scrapes/"+scrapeID+"/agent/stop", bytes.NewReader([]byte("{}")))
	req.Header.Set("Content-Type", "application/json")
	stopResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusConflict {
		t.Fatalf("stop with no run should 409, got %d", stopResp.StatusCode)
	}
}
