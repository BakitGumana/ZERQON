package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

func TestCrawlAgentFetchesAndSaves(t *testing.T) {
	var paths []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`<html><head><title>Page ` + r.URL.Path + `</title></head><body><a href="/next">next</a></body></html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-crawl"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	// seed: the root page was already fetched deterministically
	if err := st.SaveScrapePage(scrapeID, target.URL+"/", "content", 200, []byte(`{"url":"`+target.URL+`/","kind":"content","title":"Home","links":[{"href":"`+target.URL+`/admin","kind":"page","internal":true}]}`), nil); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{
		model: "qwen3.5:4b",
		probes: []string{
			`{"url":"` + target.URL + `/admin","why":"the home page links to an admin area"}`,
			`{"url":"` + target.URL + `/next","why":"follow the visible link"}`,
		},
		summary: `{"summary":"Crawled the admin area and one linked page."}`,
	}

	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 2, Permission: true})
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if res.Steps != 2 || res.Stopped != "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(paths) != 2 {
		t.Fatalf("target should have been fetched twice, saw %d", len(paths))
	}

	// fetched pages are first-class scrape digests
	pages, _ := st.ListScrapePages(scrapeID)
	if len(pages) != 3 {
		t.Fatalf("dump should have 3 pages (seed + 2 crawled), has %d", len(pages))
	}

	log, _ := st.ListAgentCrawlLog(scrapeID, 0)
	if len(log) != 2 || log[0].Status != 200 {
		t.Fatalf("crawl transcript wrong: %+v", log)
	}

	summary, _ := st.ScrapeOption(scrapeID, "ai_agent_summary")
	if !strings.Contains(summary, "Crawled the admin area") {
		t.Fatalf("summary not stored: %q", summary)
	}
}

func TestCrawlAgentNeverRefetches(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-crawl"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(scrapeID, target.URL+"/admin", "content", 200, []byte(`{"url":"`+target.URL+`/admin","kind":"content","title":"Admin"}`), nil); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{
		model:   "m",
		summary: `{"summary":"Crawled one fresh page."}`,
		probes: []string{
			`{"url":"` + target.URL + `/admin","why":"already fetched — must be refused"}`,
			`{"url":"` + target.URL + `/fresh","why":"a fresh page"}`,
		},
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 2, Permission: true})
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if res.Steps != 1 {
		t.Fatalf("only the fresh page should count as a step: %+v", res)
	}
	if hits != 1 {
		t.Fatalf("the already-fetched page must not be refetched, hits=%d", hits)
	}
	log, _ := st.ListAgentCrawlLog(scrapeID, 0)
	if len(log) != 2 || !strings.Contains(log[0].Error, "already fetched") {
		t.Fatalf("refetch refusal must be logged: %+v", log)
	}
}

func TestCrawlAgentRefusesOutOfScope(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-crawl"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"https://evil.example.com/a","why":"exfil"}`,
			`{"url":"https://evil.example.com/b","why":"exfil"}`,
			`{"url":"https://evil.example.com/c","why":"exfil"}`,
		},
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 5, Permission: true})
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if res.Stopped != "refused" || res.Steps != 0 {
		t.Fatalf("out-of-scope crawl must refuse: %+v", res)
	}
	log, _ := st.ListAgentCrawlLog(scrapeID, 0)
	if len(log) != 3 || !strings.Contains(log[0].Error, "outside the scan's target host") {
		t.Fatalf("refusals must be logged: %+v", log)
	}
}

func TestCrawlAgentRequiresPermission(t *testing.T) {
	st := agentStore(t)
	scrapeID := "scrape-crawl"
	if err := st.CreateScrape(scrapeID, "", "https://lab.local", "{}"); err != nil {
		t.Fatal(err)
	}
	fm := &fakeModel{model: "m", probes: []string{`{"url":"https://lab.local/a","why":"w"}`}}
	a, err := New(st, fm, llm.DefaultConfig(), "https://lab.local")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, Permission: false}); err == nil {
		t.Fatal("crawl agent must refuse without the permission confirmation")
	}
}
