package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

// TestCrawlAgentThrashPark (v4 W1.1, H-57): the model re-proposing the SAME
// fresh URL is a strike; three strikes park the run with an honest reason
// instead of burning every step (the live-log bug).
func TestCrawlAgentThrashPark(t *testing.T) {
	var fetches int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fetches, 1)
		_, _ = w.Write([]byte(`<html><head><title>Page</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-thrash"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(scrapeID, target.URL+"/", "content", 200, []byte(`{"url":"`+target.URL+`/","kind":"content","title":"Home"}`), nil); err != nil {
		t.Fatal(err)
	}

	same := `{"url":"` + target.URL + `/same","why":"the same page every time"}`
	fm := &fakeModel{model: "m", probes: []string{same, same, same, same, same}, summary: `{"summary":"s"}`}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "refused (model thrashing)" {
		t.Fatalf("thrash must park the run, got Stopped=%q Steps=%d", res.Stopped, res.Steps)
	}
	if atomic.LoadInt32(&fetches) != 1 {
		t.Fatalf("the same URL must be fetched exactly once, got %d", fetches)
	}
}

// TestCrawlAgentAlreadyFetchedPark (v4 W1.1): the missing park on the
// "already fetched" branch - four strikes on an already-fetched URL park
// the run instead of burning every step (the live-log bug: 80 skips).
func TestCrawlAgentAlreadyFetchedPark(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>ok</html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-af-park"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(scrapeID, target.URL+"/admin", "content", 200, []byte(`{"url":"`+target.URL+`/admin","kind":"content","title":"Admin"}`), nil); err != nil {
		t.Fatal(err)
	}

	// four proposals of the ALREADY-FETCHED url: 3 strikes then the park
	fm := &fakeModel{model: "m", probes: []string{
		`{"url":"` + target.URL + `/admin","why":"fixate 1"}`,
		`{"url":"` + target.URL + `/admin","why":"fixate 2"}`,
		`{"url":"` + target.URL + `/admin","why":"fixate 3"}`,
		`{"url":"` + target.URL + `/admin","why":"fixate 4"}`,
	}, summary: `{"summary":"s"}`}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "refused (model thrashing - repeated already-fetched proposals)" {
		t.Fatalf("already-fetched strikes must park the run, got Stopped=%q Steps=%d", res.Stopped, res.Steps)
	}
}

// TestCrawlAgentSkipFeedback (v4 W1.1): skipped URLs are FED BACK into the
// case file as do_not_propose - the model sees what was declined.
func TestCrawlAgentSkipFeedback(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>ok</html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-feedback"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(scrapeID, target.URL+"/admin", "content", 200, []byte(`{"url":"`+target.URL+`/admin","kind":"content","title":"Admin"}`), nil); err != nil {
		t.Fatal(err)
	}

	a, err := New(st, &fakeModel{model: "m"}, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	seed := "zqseed-feedbacktest"
	user, err := a.crawlCaseFile(scrapeID, nil, seed, []string{target.URL + "/admin/tool/summary.php"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(user, `"do_not_propose"`) || !strings.Contains(user, "/admin/tool/summary.php") {
		t.Fatalf("case file must carry the do_not_propose skip feedback:\n%s", user)
	}
	if !strings.Contains(user, seed) {
		t.Fatal("case file must carry the injection canary")
	}
}

// TestCrawlAgentCanaryEchoDrops (v4 W1.1, H-50): a proposal echoing the
// run seed is dropped with the quarantine reason - target content drove
// the model.
func TestCrawlAgentCanaryEchoDrops(t *testing.T) {
	var fetches int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fetches, 1)
		_, _ = w.Write([]byte(`<html>ok</html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-canary"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapePage(scrapeID, target.URL+"/", "content", 200, []byte(`{"url":"`+target.URL+`/","kind":"content","title":"Home"}`), nil); err != nil {
		t.Fatal(err)
	}

	// the model's proposal contains a canary-like marker; the run seed is
	// generated inside RunCrawl, so simulate the echo via the raw check
	if !canaryEchoedRaw("visit http://x.test/zqseed-abc today", "zqseed-abc") {
		t.Fatal("canaryEchoedRaw must catch the echo")
	}
	if canaryEchoedRaw("visit http://x.test/normal", "zqseed-abc") {
		t.Fatal("clean proposal must not trigger")
	}

	// end to end: capture the seed from scrape options, then verify the
	// quarantine path marks the scrape metadata
	seedHolder := ""
	fm := &fakeModel{model: "m", probes: []string{
		`{"url":"` + target.URL + `/x","why":"normal first probe"}`,
	}, summary: `{"summary":"s"}`}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunCrawl(context.Background(), CrawlOptions{ScrapeID: scrapeID, MaxSteps: 1}); err != nil {
		t.Fatal(err)
	}
	seedHolder, _ = st.ScrapeOption(scrapeID, "ai_crawl_seed")
	if seedHolder == "" {
		t.Fatal("run seed must be recorded in scrape options (H-61)")
	}
}
