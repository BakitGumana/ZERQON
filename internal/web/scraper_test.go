package web

// Scraper endpoint tests (docs/scraper-plan.md): start/409/stop lifecycle,
// delete guardrails, export headers. The scraping engine itself is tested
// in internal/scraper; here we prove the API surface behaves.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// slowSite serves a page linking to one slow page so a scrape stays
// running long enough to exercise 409/stop.
func slowSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><h1>Slow site</h1><p>%s</p><a href="/slow">next</a></body></html>`,
			strings.Repeat("filler ", 80))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><h1>Slow page</h1><p>%s</p></body></html>`, strings.Repeat("filler ", 80))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func waitScraperDone(t *testing.T, api *httptest.Server) map[string]any {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		_, st := doJSON(t, "GET", api.URL+"/api/scrape", nil)
		if s, _ := st["status"].(string); s != "running" {
			return st
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("scrape did not finish in time")
	return nil
}

func TestScrapeLifecycle(t *testing.T) {
	api, _ := wsTestServer(t)
	site := slowSite(t)

	// start
	resp, body := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{
		"target": site.URL, "max_pages": 5, "raw_html": true,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d %v", resp.StatusCode, body)
	}
	scrapeID, _ := body["scrape_id"].(string)
	if scrapeID == "" {
		t.Fatalf("no scrape id: %v", body)
	}

	// second start while running -> 409
	resp2, _ := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{"target": site.URL})
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("second start: %d, want 409", resp2.StatusCode)
	}

	// status is live and running
	_, live := doJSON(t, "GET", api.URL+"/api/scrape", nil)
	if s, _ := live["status"].(string); s != "running" {
		t.Errorf("live status %v", live)
	}

	// stop
	respS, _ := doJSON(t, "POST", api.URL+"/api/scrapes/"+scrapeID+"/stop", map[string]any{})
	if respS.StatusCode != http.StatusAccepted {
		t.Errorf("stop: %d", respS.StatusCode)
	}
	final := waitScraperDone(t, api)
	if s, _ := final["status"].(string); s != "stopped" {
		t.Errorf("final status %v, want stopped", final)
	}

	// stop when nothing runs -> 409
	respS2, _ := doJSON(t, "POST", api.URL+"/api/scrapes/"+scrapeID+"/stop", map[string]any{})
	if respS2.StatusCode != http.StatusConflict {
		t.Errorf("stop of finished scrape: %d, want 409", respS2.StatusCode)
	}

	// delete works after stop; cascade verified in storage tests
	respD, _ := doJSON(t, "DELETE", api.URL+"/api/scrapes/"+scrapeID, nil)
	if respD.StatusCode != http.StatusOK {
		t.Errorf("delete: %d", respD.StatusCode)
	}
	respG, _ := doJSON(t, "GET", api.URL+"/api/scrapes/"+scrapeID, nil)
	if respG.StatusCode != http.StatusNotFound {
		t.Errorf("get after delete: %d, want 404", respG.StatusCode)
	}
}

func TestScrapeDeleteWhileRunningRefused(t *testing.T) {
	api, _ := wsTestServer(t)
	site := slowSite(t)
	resp, body := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{"target": site.URL, "max_pages": 5})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	id, _ := body["scrape_id"].(string)
	respD, _ := doJSON(t, "DELETE", api.URL+"/api/scrapes/"+id, nil)
	if respD.StatusCode != http.StatusConflict {
		t.Errorf("delete while running: %d, want 409", respD.StatusCode)
	}
	doJSON(t, "POST", api.URL+"/api/scrapes/"+id+"/stop", map[string]any{})
	waitScraperDone(t, api)
}

func TestScrapeCollectionsOption(t *testing.T) {
	api, _ := wsTestServer(t)
	// a list page + per-item views: the collections option must round-trip
	// through the API and capture the views
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>List</title></head><body><p>%s</p>
			<form><select name="item"><option value="1">One</option><option value="2">Two</option></select></form>
			</body></html>`, strings.Repeat("list ", 100))
	})
	mux.HandleFunc("/view.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>View %s</title></head><body><h1>View %s</h1><p>%s</p></body></html>`,
			r.URL.Query().Get("id"), r.URL.Query().Get("id"), strings.Repeat("view ", 100))
	})
	site := httptest.NewServer(mux)
	t.Cleanup(site.Close)

	resp, body := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{
		"target": site.URL + "/", "max_pages": 5,
		"collections": []map[string]any{{
			"select": "item",
			"views":  map[string]string{"view": "view.php?id={id}"},
		}},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d %v", resp.StatusCode, body)
	}
	id, _ := body["scrape_id"].(string)
	waitScraperDone(t, api)

	_, rep := doJSON(t, "GET", api.URL+"/api/scrapes/"+id+"/harvest", nil)
	counts, _ := rep["counts"].(map[string]any)
	if n, _ := counts["list-item"].(float64); n != 2 {
		t.Errorf("list-item count: %v", counts)
	}
	if n, _ := counts["item-view"].(float64); n != 2 {
		t.Errorf("item-view count: %v", counts)
	}
}

func TestScrapeExportUnknownID(t *testing.T) {
	api, _ := wsTestServer(t)
	resp, _ := doJSON(t, "GET", api.URL+"/api/scrapes/nope/export?format=json", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("export unknown: %d, want 404", resp.StatusCode)
	}
	respBad, _ := doJSON(t, "GET", api.URL+"/api/scrapes/nope/export?format=xml", nil)
	if respBad.StatusCode != http.StatusBadRequest {
		t.Errorf("export bad format: %d, want 400", respBad.StatusCode)
	}
}

func TestScrapeHarvestEndpoint(t *testing.T) {
	api, _ := wsTestServer(t)
	// a site with an email, a table and a kv leak: the harvest endpoint
	// returns them grouped, with honest zero counts when nothing matched
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Harvest me</title></head><body>
			<p>Mail hr@corp.test about version: 3.2.1</p>
			<p>%s</p><a href="/about">about</a>
			<table><tr><th>ID</th></tr><tr><td>77</td></tr></table></body></html>`,
			strings.Repeat("filler ", 120))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><h1>About</h1><p>%s</p></body></html>`, strings.Repeat("about ", 120))
	})
	site := httptest.NewServer(mux)
	t.Cleanup(site.Close)

	resp, body := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{
		"target": site.URL, "max_pages": 2,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d %v", resp.StatusCode, body)
	}
	id, _ := body["scrape_id"].(string)
	waitScraperDone(t, api)

	_, rep := doJSON(t, "GET", api.URL+"/api/scrapes/"+id+"/harvest", nil)
	counts, _ := rep["counts"].(map[string]any)
	if counts == nil {
		t.Fatalf("no counts: %v", rep)
	}
	if n, _ := counts["contact"].(float64); n < 1 {
		t.Errorf("contact count: %v", counts)
	}
	if n, _ := counts["table-row"].(float64); n < 1 {
		t.Errorf("table-row count: %v", counts)
	}
	if n, _ := counts["kv"].(float64); n < 1 {
		t.Errorf("kv count: %v", counts)
	}
	contacts, _ := rep["contacts"].([]any)
	if len(contacts) > 0 {
		c, _ := contacts[0].(map[string]any)
		if c["value"] != "hr@corp.test" {
			t.Errorf("contact value: %v", c["value"])
		}
	}

	// unknown id -> 404
	resp404, _ := doJSON(t, "GET", api.URL+"/api/scrapes/nope/harvest", nil)
	if resp404.StatusCode != http.StatusNotFound {
		t.Errorf("harvest unknown: %d, want 404", resp404.StatusCode)
	}
}

func TestScrapeExportHeadersAndRedaction(t *testing.T) {
	api, _ := wsTestServer(t)
	site := slowSite(t)

	// run a real scrape to completion against the slow site (small + fast
	// enough) - the engine tests cover fidelity; here we assert the
	// DOWNLOAD behavior: headers, attachment name, redaction notice.
	_, body := doJSON(t, "POST", api.URL+"/api/scrape", map[string]any{
		"target": site.URL, "max_pages": 2, "raw_html": true,
	})
	id, _ := body["scrape_id"].(string)
	waitScraperDone(t, api)

	req, err := http.NewRequest("GET", api.URL+"/api/scrapes/"+id+"/export?format=json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export: %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, ".json") {
		t.Errorf("disposition %q", cd)
	}
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "notice") {
		t.Error("export should carry the redaction notice")
	}
}
