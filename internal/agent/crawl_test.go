package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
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

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 2})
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
	probes := crawlProbeRows(log)
	if len(probes) != 2 || probes[0].Status != 200 {
		t.Fatalf("crawl transcript wrong: %+v", probes)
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

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 2})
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
	skips := crawlSkipRows(log)
	if len(skips) != 1 || !strings.Contains(skips[0].Error, "already fetched") {
		t.Fatalf("refetch skip must be logged: %+v", skips)
	}
}

// crawlProbeRows filters the crawl transcript to sent fetches (v3 C3 added
// think/skip/done kinds alongside probes).
func crawlProbeRows(rows []storage.AgentCrawlRow) []storage.AgentCrawlRow {
	var out []storage.AgentCrawlRow
	for _, r := range rows {
		if r.Kind == "" || r.Kind == "probe" {
			out = append(out, r)
		}
	}
	return out
}

// crawlSkipRows filters the crawl transcript to dispatcher skips.
func crawlSkipRows(rows []storage.AgentCrawlRow) []storage.AgentCrawlRow {
	var out []storage.AgentCrawlRow
	for _, r := range rows {
		if r.Kind == "skip" {
			out = append(out, r)
		}
	}
	return out
}

func TestCrawlAgentFetchesAcrossHosts(t *testing.T) {
	// no host confinement: the crawl agent follows the model's picks to a
	// second server unrelated to the scrape's seed target
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>other host page</html>"))
	}))
	defer other.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-crawl"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{
		model:   "m",
		summary: `{"summary":"Crawled one cross-host page."}`,
		probes: []string{
			`{"url":"` + other.URL + `/a","why":"follow the off-host link"}`,
		},
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 5})
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if res.Steps != 1 {
		t.Fatalf("cross-host crawl must proceed: %+v", res)
	}
	pages, _ := st.ListScrapePages(scrapeID)
	if len(pages) != 1 {
		t.Fatalf("cross-host page must land as a digest, got %d pages", len(pages))
	}
}
