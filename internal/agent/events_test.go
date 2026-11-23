package agent

// C3 emitter tests: the run's transcript lines reach the injected Emitter
// with the right kinds and run identity.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

func TestAgentEmitsTranscriptEvents(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>page</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/a","why":"explore a"}`,
			`{"url":"` + target.URL + `/a","why":"repeat"}`,
			`{"url":"","why":"done"}`,
		},
		summary: `{"summary":"all done"}`,
	}

	var kinds []string
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 8,
		Emitter: func(ev AgentEvent) {
			if ev.RunID != scanID || ev.RunKind != "scan" {
				t.Errorf("event identity wrong: %+v", ev)
			}
			kinds = append(kinds, ev.Kind)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// expected: think(a) → probe(a) → think(repeat) → skip(already explored)
	// → think(done) → done ... (+ summary after)
	joined := strings.Join(kinds, ",")
	if !strings.Contains(joined, "think,probe") {
		t.Fatalf("missing think→probe sequence: %v", kinds)
	}
	if !strings.Contains(joined, "skip") {
		t.Fatalf("repeat proposal must emit a skip: %v", kinds)
	}
	if kinds[len(kinds)-1] != EventDone {
		t.Fatalf("run must end with a done event: %v", kinds)
	}
	if res.Steps != 1 {
		t.Fatalf("only the first probe should send (repeat skipped, then done): %+v", res)
	}
}

func TestCrawlEmitsTranscriptEvents(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>page " + r.URL.Path + "</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scrapeID := "scrape-events"
	if err := st.CreateScrape(scrapeID, "", target.URL, "{}"); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/p1","why":"first"}`,
			`{"url":"","why":"dump covers the site"}`,
		},
		summary: `{"summary":"crawled one"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	var kinds []string
	res, err := a.RunCrawl(context.Background(), CrawlOptions{
		ScrapeID: scrapeID, MaxSteps: 5,
		Emitter: func(ev AgentEvent) {
			if ev.RunID != scrapeID || ev.RunKind != "crawl" {
				t.Errorf("event identity wrong: %+v", ev)
			}
			kinds = append(kinds, ev.Kind)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(kinds) < 3 || kinds[0] != EventThink || kinds[1] != EventProbe || kinds[len(kinds)-1] != EventDone {
		t.Fatalf("crawl event sequence wrong: %v", kinds)
	}
	if res.Steps != 1 {
		t.Fatalf("done contract must end the crawl: %+v", res)
	}
}
