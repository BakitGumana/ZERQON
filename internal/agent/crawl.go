package agent

// Crawl mode (phase 6a-2): the model directs the SCRAPER. Read-only by
// contract - every fetch is a GET through the same extract/classify pipeline
// the deterministic crawl uses, so picked pages land as first-class scrape
// digests. Same invariants as probe mode: target host only, caps, refusal
// logging, three-strike stop, Stop button.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/scraper"
)

// CrawlPromptVersion pins the crawl-agent prompt contract.
const CrawlPromptVersion = 1

// CrawlSystemPrompt is pinned.
const CrawlSystemPrompt = `You direct a read-only website crawl for ZERQON, an authorized-scanning tool.
The operator owns the target. You see digests of pages already fetched (title, kind,
headings, links) and your recent fetches. Pick the ONE same-host page that would make
the dump most useful: unread sections, admin-looking paths, API hints, pagination.
Never re-propose a page that is already fetched - those are skipped and counted
against you.

GET only - you cannot submit forms or change state, and a dispatcher skips anything
it refuses (logged, never repeated).

Return exactly one JSON object:
  url   absolute same-host URL to fetch next; the EMPTY STRING means "the dump
        covers the site" and ends the crawl cleanly
  why   one sentence, max 300 chars
No prose outside the JSON object.`

// CrawlOptions configures one crawl run.
type CrawlOptions struct {
	ScrapeID string
	MaxSteps int

	// Session (C8): the operator's cookie/bearer rides every fetch.
	Session *SessionCredentials

	// Emitter receives the live transcript lines (v3 C3); nil = silent.
	Emitter Emitter
}

// CrawlResult summarizes one crawl run.
type CrawlResult struct {
	ScrapeID string   `json:"scrape_id"`
	Model    string   `json:"model"`
	Steps    int      `json:"steps"`
	Stopped  string   `json:"stopped,omitempty"` // cancelled | refused
	Errors   []string `json:"errors,omitempty"`
}

// rawCrawlTarget mirrors the model's reply.
type rawCrawlTarget struct {
	URL string `json:"url"`
	Why string `json:"why"`
}

// crawlDigestLite mirrors the digest fields the loop reasons about.
type crawlDigestLite struct {
	Title    string `json:"title"`
	Kind     string `json:"kind"`
	Headings []struct {
		Level int    `json:"level"`
		Text  string `json:"text"`
	} `json:"headings"`
	Links []struct {
		Href     string `json:"href"`
		Text     string `json:"text,omitempty"`
		Kind     string `json:"kind"`
		Internal bool   `json:"internal"`
	} `json:"links"`
}

func parseCrawlDigest(digest string) *crawlDigestLite {
	var d crawlDigestLite
	if err := json.Unmarshal([]byte(digest), &d); err != nil {
		return nil
	}
	return &d
}

// RunCrawl executes the crawl loop for one scrape.
func (a *Agent) RunCrawl(ctx context.Context, opts CrawlOptions) (*CrawlResult, error) {
	row, err := a.store.GetScrape(opts.ScrapeID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("agent: scrape %s not found", opts.ScrapeID)
	}
	maxSteps := opts.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	if maxSteps > HardMaxSteps {
		maxSteps = HardMaxSteps
	}

	// already-fetched set: the crawl agent never refetches
	fetched := map[string]bool{}
	if pages, perr := a.store.ListScrapePages(opts.ScrapeID); perr == nil {
		for _, p := range pages {
			fetched[strings.TrimRight(p.URL, "/")] = true
		}
	}

	res := &CrawlResult{ScrapeID: opts.ScrapeID, Model: a.model.Model()}
	failures := 0
	fetchCount := 0
	var recent []probeRecord

	// v4 W1.1: quarantine parity with the scan agent (H-50/H-57/H-61) -
	// the live-log bug: the "already fetched" branch never parked, so the
	// model thrashed on one URL for the entire run. The run seed doubles
	// as the injection canary and the recorded reproducibility seed.
	runSeed := newRunSeed()
	lastProposed := ""
	var doNotPropose []string // skipped URLs fed back into the case file
	_ = a.store.MergeScrapeOptions(opts.ScrapeID, map[string]string{
		"ai_crawl_seed":           runSeed,
		"ai_crawl_prompt_version": fmt.Sprint(CrawlPromptVersion),
		"ai_crawl_model":          a.model.Model(),
	})

	for step := 1; step <= maxSteps; step++ {
		if ctx.Err() != nil {
			res.Stopped = "cancelled"
			break
		}

		raw, err := a.nextCrawlTarget(ctx, opts.ScrapeID, recent, runSeed, doNotPropose)
		if err != nil {
			if ctx.Err() != nil {
				res.Stopped = "cancelled"
				break
			}
			failures++
			res.noteError(fmt.Sprintf("step %d: %v", step, err))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}
		url := strings.TrimSpace(raw.URL)
		if url == "" {
			a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventDone, "crawl complete (model done)", "", fetchCount, 0)
			break // done contract: the model says the dump covers the site
		}
		// v4 W1.1 - quarantine 1: prompt-injection canary (H-50). The model
		// echoing the run seed means target content drove it; the proposal
		// is dropped and the event recorded.
		if canaryEchoedRaw(raw.URL+" "+raw.Why, runSeed) {
			skipReason := "quarantine: prompt-injection canary echoed - target content drove the model"
			_ = a.store.AddAgentCrawlLogKind(opts.ScrapeID, EventSkip, step, url, strings.TrimSpace(raw.Why), 0, "", skipReason)
			a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventSkip, skipReason, url, step, 0)
			_ = a.store.MergeScrapeOptions(opts.ScrapeID, map[string]string{"ai_crawl_injection_detected": fmt.Sprint(step)})
			failures++
			if failures >= 3 {
				res.Stopped = "quarantined (model followed injected content)"
				break
			}
			continue
		}
		// v4 W1.1 - quarantine 2: thrash (H-57). The same URL twice in a
		// row is a strike; three strikes end the run honestly.
		if url == lastProposed {
			failures++
			res.noteError(fmt.Sprintf("step %d: thrash - identical proposal repeated", step))
			if failures >= 3 {
				res.Stopped = "refused (model thrashing)"
				break
			}
		}
		lastProposed = url
		why := truncate(strings.TrimSpace(raw.Why), probeMaxWhy)
		a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventThink, why, url, step, 0)

		// dispatcher: scope + crawl-specific rules (no refetch). Skips are
		// logged and fed back - they strike, but never read as refusals.
		spec := &probeSpec{URL: url, Why: why}
		if verr := a.dispatchChecks(spec); verr != nil {
			_ = a.store.AddAgentCrawlLogKind(opts.ScrapeID, EventSkip, step, url, why, 0, "", "skipped: "+verr.Error())
			a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventSkip, "skipped: "+verr.Error(), url, step, 0)
			failures++
			res.noteError(fmt.Sprintf("step %d: %v", step, verr))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}
		if fetched[strings.TrimRight(url, "/")] {
			_ = a.store.AddAgentCrawlLogKind(opts.ScrapeID, EventSkip, step, url, why, 0, "", "skipped: already fetched")
			a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventSkip, "skipped: already fetched", url, step, 0)
			failures++
			res.noteError(fmt.Sprintf("step %d: already fetched", step))
			// v4 W1.1: the skip is FED BACK - the case file tells the model
			// not to re-propose it (the live-log bug: 80 skips, no feedback)
			doNotPropose = append(doNotPropose, url)
			if len(doNotPropose) > 10 {
				doNotPropose = doNotPropose[len(doNotPropose)-10:]
			}
			// THE PARK: three "already fetched" strikes end the run honestly
			// (this check was missing - the model thrashed for the whole run)
			if failures >= 3 {
				res.Stopped = "refused (model thrashing - repeated already-fetched proposals)"
				break
			}
			continue
		}
		failures = 0

		// fetch through the scraper's own pipeline: the picked page becomes
		// a first-class scrape digest. The operator's session (C8) rides
		// every fetch so gated pages land as first-class digests.
		hdrs := map[string]string{}
		if opts.Session != nil {
			if opts.Session.CookieA != "" {
				hdrs["Cookie"] = opts.Session.CookieA
			}
			if opts.Session.Bearer != "" {
				hdrs["Authorization"] = "Bearer " + opts.Session.Bearer
			}
			for k, v := range opts.Session.Headers {
				if strings.TrimSpace(k) != "" {
					hdrs[k] = v
				}
			}
		}
		callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+15*time.Second)
		page, ferr := scraper.FetchDigest(callCtx, a.http, url, hdrs)
		cancel()

		status, snippet, reqErr := 0, "", ""
		if ferr != nil {
			reqErr = ferr.Error()
			if ctx.Err() != nil {
				_ = a.store.AddAgentCrawlLog(opts.ScrapeID, step, url, why, 0, "", "cancelled")
				res.Stopped = "cancelled"
				break
			}
		} else {
			status = page.Code
			snippet = truncate(page.Title+" | "+page.MetaDesc, DefaultSnippetCap)
		}

		if page != nil {
			digestJSON, _ := json.Marshal(page)
			_ = a.store.SaveScrapePage(opts.ScrapeID, url, page.Kind, page.Code, digestJSON, nil)
			fetched[strings.TrimRight(url, "/")] = true
		}
		_ = a.store.AddAgentCrawlLog(opts.ScrapeID, step, url, why, status, snippet, reqErr)
		a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventProbe, why, url, step, status)
		fetchCount++
		res.Steps = fetchCount
		recent = appendRecent(recent, probeRecord{URL: url, Why: why, Status: status, Snippet: modelSnippet(snippet, reqErr)})
	}

	if ctx.Err() == nil && res.Steps > 0 {
		a.crawlSummary(ctx, opts.ScrapeID, res)
	}
	a.emit(opts.Emitter, "crawl", opts.ScrapeID, EventDone, crawlDoneText(res), "", res.Steps, 0)
	_ = a.store.AddAgentCrawlLogKind(opts.ScrapeID, EventDone, res.Steps, "", crawlDoneText(res), 0, "", "")
	return res, nil
}

// crawlDoneText renders the terminal's final line for one crawl run.
func crawlDoneText(res *CrawlResult) string {
	if res.Stopped != "" {
		return "crawl " + res.Stopped + " after " + itoa(res.Steps) + " page(s)"
	}
	return "crawl finished: " + itoa(res.Steps) + " page(s) fetched"
}

func (r *CrawlResult) noteError(msg string) {
	if len(r.Errors) < 5 {
		r.Errors = append(r.Errors, msg)
	}
}

// nextCrawlTarget asks the model for the next page to fetch (raw; the
// dispatcher validates so refusals are logged with the attempted URL).
func (a *Agent) nextCrawlTarget(ctx context.Context, scrapeID string, recent []probeRecord, seed string, doNotPropose []string) (*rawCrawlTarget, error) {
	user, err := a.crawlCaseFile(scrapeID, recent, seed, doNotPropose)
	if err != nil {
		return nil, err
	}
	var raw rawCrawlTarget
	if _, err := a.model.ChatJSON(ctx, CrawlSystemPrompt, user, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}

// crawlCaseFile renders fetched digests, the injection canary (v4 W1.1),
// the do-not-propose skip feedback, and recent fetches as the loop context.
func (a *Agent) crawlCaseFile(scrapeID string, recent []probeRecord, seed string, doNotPropose []string) (string, error) {
	pages, err := a.store.ListScrapePages(scrapeID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`{`)
	// v4 W1.1 (H-50): the injection canary, shaped as target-supplied content
	if seed != "" {
		fmt.Fprintf(&b, `%s,`, canaryLine(seed))
	}
	// v4 W1.1: explicit skip feedback - the model sees which URLs were
	// declined and why (the live-log bug: 80 skips with zero feedback)
	if len(doNotPropose) > 0 {
		b.WriteString(`"do_not_propose":[`)
		for i, u := range doNotPropose {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `%s`, jstr(truncate(u, 200)))
		}
		b.WriteString(`],`)
	}
	fmt.Fprintf(&b, `"target":%s,"fetched_pages":[`, jstr(truncate(a.target, 200)))
	n := 0
	for _, p := range pages {
		if n >= 12 {
			break
		}
		dg := parseCrawlDigest(p.Digest)
		if dg == nil {
			continue
		}
		if n > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"kind":%s,"title":%s`, jstr(truncate(p.URL, 200)), jstr(p.Kind), jstr(truncate(dg.Title, 120)))
		if len(dg.Headings) > 0 {
			var hs []string
			for i, h := range dg.Headings {
				if i >= 4 {
					break
				}
				hs = append(hs, h.Text)
			}
			fmt.Fprintf(&b, `,"headings":%s`, jstr(strings.Join(hs, " | ")))
		}
		var internalLinks []string
		for _, l := range dg.Links {
			if l.Kind == "page" && l.Internal && strings.TrimSpace(l.Href) != "" {
				internalLinks = append(internalLinks, l.Href)
			}
			if len(internalLinks) >= 6 {
				break
			}
		}
		if len(internalLinks) > 0 {
			fmt.Fprintf(&b, `,"unread_links":%s`, jstr(strings.Join(internalLinks, ", ")))
		}
		b.WriteByte('}')
		n++
	}
	b.WriteString(`],"recent_fetches":[`)
	for i, p := range recent {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"status":%d}`, jstr(truncate(p.URL, 200)), p.Status)
	}
	b.WriteString(`]}`)
	return b.String(), nil
}

// crawlSummary stores the campaign summary in the scrape's options JSON.
func (a *Agent) crawlSummary(ctx context.Context, scrapeID string, res *CrawlResult) {
	var recent []probeRecord
	rows, err := a.store.ListAgentCrawlLog(scrapeID, maxRecentProbes)
	if err == nil {
		tail := rows
		if len(tail) > maxRecentProbes {
			tail = tail[len(tail)-maxRecentProbes:]
		}
		for _, r := range tail {
			recent = append(recent, probeRecord{URL: r.URL, Why: r.Why, Status: r.Status, Snippet: r.Snippet})
		}
	}

	var b strings.Builder
	b.WriteString(`{"task":"summary"`)
	fmt.Fprintf(&b, `,"target":%s`, jstr(truncate(a.target, 200)))
	b.WriteString(`,"fetched":[`)
	for i, p := range recent {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"status":%d,"excerpt":%s}`, jstr(truncate(p.URL, 200)), p.Status, jstr(truncate(p.Snippet, probeMaxSnippetM)))
	}
	b.WriteString(`]}`)

	var raw struct {
		Summary string `json:"summary"`
	}
	if _, err := a.model.ChatJSON(ctx, CrawlSystemPrompt+
		"\n\nNOW summarize the crawl. Return one JSON object:"+
		"\n  summary  2-3 sentences: what was crawled and what the dump now covers, max 300 chars", b.String(), &raw); err != nil {
		res.noteError(fmt.Sprintf("summary: %v", err))
		return
	}
	if s := strings.TrimSpace(raw.Summary); s != "" {
		_ = a.store.MergeScrapeOptions(scrapeID, map[string]string{"ai_agent_summary": truncate(s, 300)})
	}
}
