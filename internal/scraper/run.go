package scraper

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// ScrapeSettings carries transport + auth configuration for the scrape's
// HTTP client. The web layer builds it from the console's auth options.
// Bearer is memory-only: it never touches the database and never appears
// in an export.
type ScrapeSettings struct {
	Rate    float64 `json:"rate,omitempty"`    // requests/sec, default 2
	Timeout float64 `json:"timeout,omitempty"` // per-request seconds, default 15
	UA      string  `json:"user_agent,omitempty"`
	Cookie  string  `json:"cookie,omitempty"` // raw Cookie header
	Bearer  string  `json:"bearer,omitempty"` // Authorization: Bearer value
	// Headers are extra request headers from the operator's session
	// (memory-only; never persisted or exported).
	Headers map[string]string `json:"-"`
}

// newRun validates the target, builds the HTTP client, and records the
// scrape row. The host (host:port) is the scope boundary for the whole run.
func newRun(st *storage.Store, target, workspaceID string, opts Options, ss *ScrapeSettings) (*Run, error) {
	t := target
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(strings.TrimSpace(t))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad target %q", target)
	}
	if u.Path == "" {
		u.Path = "/" // canonical target URL: host alone gains the trailing slash
	}
	if ss == nil {
		ss = &ScrapeSettings{}
	}
	rate := ss.Rate
	if rate <= 0 {
		rate = 2
	}
	timeout := ss.Timeout
	if timeout <= 0 {
		timeout = 15
	}
	cs := &core.ScanSettings{
		Target:       u.String(),
		Rate:         rate,
		Concurrency:  1, // serialized: the scrape is a polite crawl
		Timeout:      timeout,
		MaxRedirects: 5,
		UserAgent:    ss.UA,
		AuthCookie:   ss.Cookie,
	}
	client, err := httpclient.New(cs)
	if err != nil {
		return nil, fmt.Errorf("http client: %w", err)
	}
	// the anonymous twin: identical transport, never authenticated — the
	// Stage C walk uses it to record the unauthenticated view, then the
	// authed client re-walks gated paths for the permission map.
	cs.AuthCookie = ""
	anonClient, err := httpclient.New(cs)
	if err != nil {
		return nil, fmt.Errorf("http client (anon): %w", err)
	}
	// generous request allowance: the stage caps below are the real
	// budget; the scope ceiling just backstops a logic bug. The allowlist
	// is inert (unenforced): the scraper follows where the target leads.
	if sc, serr := core.NewScope(u.String(), false, false); serr == nil {
		sc.MaxRequests = 2000
		client.SetScope(sc)
	}

	id := uuid.NewString()
	now := time.Now()
	optJSON, _ := json.Marshal(opts)
	if err := st.CreateScrape(id, workspaceID, u.String(), string(optJSON)); err != nil {
		return nil, fmt.Errorf("record scrape: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pagBudget := opts.MaxPages / paginationShare
	if pagBudget < 4 {
		pagBudget = 4
	}
	r := &Run{
		id:         id,
		target:     u.String(),
		host:       u.Host,
		wsID:       workspaceID,
		opts:       opts,
		store:      st,
		client:     client,
		anonClient: anonClient,
		authCookie: ss.Cookie,
		bearer:     ss.Bearer,
		headers:    ss.Headers,
		browser:    opts.Browser,
		router:     map[string]bool{},
		lastSHA:    map[string]string{},
		pagBudget:  pagBudget,
		cancel:     cancel,
		ctx:        ctx,
	}
	r.stat = Status{Status: "running", ScrapeID: id, Target: u.String(), Started: &now}
	r.findingScanID = id
	return r, nil
}

// RunOnce executes one complete scrape synchronously on the caller's
// context and returns its terminal status. Unlike Manager (one active
// console scrape), this is the headless entry point autonomous workers use:
// runs are independent and cancellable by the campaign, while pages/items
// stay under the scrape's own id. When scanID is set, exposure findings land
// in THAT scan (the campaign's id) so the report and overview see them.
func RunOnce(ctx context.Context, st *storage.Store, target, workspaceID, scanID string, opts Options, settings *ScrapeSettings) (Status, error) {
	r, err := newRun(st, target, workspaceID, opts.normalize(), settings)
	if err != nil {
		return Status{}, err
	}
	if scanID != "" {
		r.findingScanID = scanID
	}
	// replace the detached context with the caller's so a campaign stop
	// cancels the network work; partial results are still persisted.
	r.cancel()
	r.ctx, r.cancel = context.WithCancel(ctx)
	r.run()
	return r.snapshotLocked(), nil
}

// run executes the stages and finalizes the record. All stage
// helpers are sequential — the scrape is deliberately serialized.
func (r *Run) run() {
	scripts, manifests := r.stageCrawl()
	// A wall is terminal: mining bundles/APIs from a challenge page is how
	// the run would invent findings about the vendor, not the target.
	if r.isBlocked() {
		r.finalize()
		return
	}
	if r.ctx.Err() == nil && len(r.opts.Collections) > 0 && r.opts.harvestOn() {
		r.stageCollections() // per-item views from select lists
	}
	if r.ctx.Err() == nil && r.opts.DownloadFiles && r.opts.harvestOn() {
		r.stageHarvestDownloads() // opt-in: fetch cataloged docs, mine metadata
	}
	if r.ctx.Err() == nil {
		apiCandidates, fingerprint := r.stageBundles(scripts)
		if r.ctx.Err() == nil && r.opts.ProbeAPIs {
			apis := r.stageAPIs(apiCandidates, fingerprint)
			r.stageConfig(fingerprint, r.resolveAppID())
			if r.ctx.Err() == nil && r.opts.dumpOn() {
				r.stageDump(apis, fingerprint)
				r.raiseExposureFindings()
			}
		}
		// Bundle/config secrets are mined independently of the API walk:
		// a key in a client asset must surface even when no API responds.
		r.raiseSecretFindings()
	}
	r.fetchManifests(manifests)
	r.finalize()
}

// finalize records the terminal status. Status precedence: explicit fail >
// operator/budget stop > clean finish.
func (r *Run) finalize() {
	r.mu.Lock()
	st := r.stat
	switch {
	case st.Status != "running":
		// fail()/stop() already set the terminal state
	case r.ctx.Err() != nil:
		if st.StopWhy == "" {
			st.StopWhy = "operator"
		}
		st.Status = "stopped"
	default:
		st.Status = "finished"
	}
	st.Current = ""
	r.stat = st
	r.mu.Unlock()

	status := st.Status
	why := st.StopWhy
	r.mu.Lock()
	pages, bundles, apis := r.stat.PagesDone, r.stat.BundlesDone, r.stat.APIPathsDone
	bytes := r.stat.Bytes
	r.mu.Unlock()
	_ = r.store.FinishScrape(r.id, status, why, pages, bundles, apis, bytes)
}

// fail marks the run failed with a reason and cancels everything.
func (r *Run) fail(err error) {
	r.mu.Lock()
	if r.stat.Status == "running" {
		r.stat.Status = "failed"
		r.stat.StopWhy = truncate(err.Error(), 300)
	}
	r.mu.Unlock()
	r.cancel()
}

// addBytes accumulates stored volume and stops the run at the ceiling.
func (r *Run) addBytes(n int64) {
	r.mu.Lock()
	r.stat.Bytes += n
	over := r.opts.MaxTotalMB > 0 && r.stat.Bytes > int64(r.opts.MaxTotalMB)*1024*1024
	r.mu.Unlock()
	if over {
		r.stop("budget")
	}
}

// baseHeaders is the header set for every scrape GET. The client adds
// User-Agent and the configured Cookie itself; Bearer rides here.
func (r *Run) baseHeaders() map[string]string {
	h := map[string]string{
		"Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
	}
	if r.bearer != "" {
		h["Authorization"] = "Bearer " + r.bearer
	}
	for k, v := range r.headers {
		if k == "" || strings.EqualFold(k, "Host") {
			continue
		}
		if _, ok := h[k]; !ok {
			h[k] = v
		}
	}
	return h
}

// ---- Stage A: crawl -------------------------------------------------------

var (
	sitemapLineRe = regexp.MustCompile(`(?im)^\s*Sitemap:\s*(\S+)`)
	sitemapLocRe  = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)
)

// stageCrawl BFS-crawls same-host pages, persisting digests + HTML as it
// goes. It returns the collected same-host script URLs (Stage B input) and
// manifest URLs (fetched at the end, off the critical path).
//
// Two rounds: round one exhausts the link graph (target + robots/sitemap
// seeds), then a bounded dictionary pass probes common paths nothing
// links to, and round two crawls whatever it uncovered — the discovered
// pages go through the exact same classify/digest/link-follow flow.
func (r *Run) stageCrawl() (scripts []string, manifests []string) {
	r.setStage("crawl")
	base, err := url.Parse(r.target)
	if err != nil {
		r.fail(err)
		return nil, nil
	}

	seen := map[string]bool{}
	prefixCount := map[string]int{}
	var queue []*url.URL

	enqueue := func(u *url.URL) {
		if u == nil || seen[u.String()] {
			return
		}
		seen[u.String()] = true
		r.noteKnown(u)
		queue = append(queue, u)
	}

	// the target itself is the first URL dequeued — an unreachable target
	// must fail the run, not be masked behind seed requests. (The seen map
	// starts EMPTY: pre-marking the target here is how it silently never
	// got crawled.)
	enqueue(base)
	// seed URLs from robots.txt (Sitemap lines harvested; Disallow paths
	// probed as advisory hidden-path candidates) + /sitemap.xml <loc>
	// entries (advisory sources: an authorized engagement may crawl
	// anywhere on the host; robots just hands us URLs we might have
	// missed). Sitemaps are parsed inline and never enter the queue
	// themselves.
	disallows := r.seedFromRobots(base, enqueue)
	r.seedFromSitemap(base, enqueue)

	seenScript := map[string]bool{}
	seenManifest := map[string]bool{}
	hc := &harvestCounters{}
	first := true

	bfs := func() {
		for len(queue) > 0 {
			if r.ctx.Err() != nil {
				return
			}
			r.mu.Lock()
			if r.stat.PagesDone >= r.opts.MaxPages {
				r.mu.Unlock()
				break
			}
			r.mu.Unlock()

			u := queue[0]
			queue = queue[1:]
			if prefixCount[prefixKey(u)] >= r.opts.PagesPerPrefix {
				continue
			}
			r.setCurrent(u.String())
			probe, err := r.fetchPage(u.String())
			if err != nil {
				if first {
					// the target itself unreachable: nothing to dump
					r.fail(fmt.Errorf("target fetch failed: %v", err))
					return
				}
				r.savePage(&Page{URL: u.String(), Kind: kindError, Code: 0, FetchedAt: time.Now()}, nil)
				first = false
				continue
			}
			first = false
			prefixCount[prefixKey(u)]++

			body := []byte(probe.Body)
			page := extractPage(body, u)
			page.Code = probe.Status
			page.Kind = classifyPage(probe.Status, probe.Headers.Get("Content-Type"), body, page)
			// Header evidence is stronger than body shape: a Vercel
			// challenge served as 403 would otherwise read as a login page.
			if v := detectChallenge(probe.Status, probe.Headers, body); v != "" {
				page.Kind = kindChallenge
			}
			r.addBytes(int64(len(body)))
			r.sniff.observe(probe.Headers, body, page.Links)
			r.noteFetched(u)
			r.mineRoutes(string(body))
			// head intel (reconn): app ids + API prefixes ride the page head
			// and inline state - the analytics beacon names the live /api/
			// mount even when no bundle yields it. Runs on EVERY HTML page
			// (waf-empty included): a hosted SPA's login shell is often
			// mislabeled, and gating this on the kind silently dropped the
			// app id that drives the whole reconn chain.
			if isHTMLKind(page.Kind) {
				r.mineHeadIntel(string(body))
				r.mineConfig(string(body), u.String(), "page")
			}

			htmlGz := []byte(nil)
			if r.opts.RawHTML && page.Kind != kindAsset {
				htmlGz = gzBytes(body)
			}
			r.savePage(page, htmlGz)

			r.mu.Lock()
			r.stat.PagesDone++
			r.stat.PagesFound = r.stat.PagesDone
			r.mu.Unlock()

			// the harvest pass rides the crawl: records persist as
			// captured, so a stop keeps partial harvests like everything
			// else. waf-empty pages join the gate: a minimal page with a
			// real <select> is a list, not a challenge screen.
			if r.opts.harvestOn() && (page.Kind == kindContent || page.Kind == kindShell || page.Kind == kindLogin || page.Kind == kindWAFEmpty) {
				r.harvestPage(u.String(), page, body, hc)
			}

			for _, s := range page.Scripts {
				if !seenScript[s] {
					seenScript[s] = true
					scripts = append(scripts, s)
				}
			}
			// same-site CDN bundles: fetched like same-host scripts; foreign
			// origins stay recorded in the digest and are never contacted.
			for _, s := range page.ExternalScripts {
				if seenScript[s] {
					continue
				}
				if u := sameSiteURL(base, s); u != nil {
					seenScript[u.String()] = true
					scripts = append(scripts, u.String())
				}
			}
			if page.Manifest != "" && !seenManifest[page.Manifest] {
				seenManifest[page.Manifest] = true
				manifests = append(manifests, page.Manifest)
			}
			// pagination walk (C7): a content page carrying ?page=N&…
			// enqueues N+1, bounded by the per-prefix cap, a run-level
			// pagination budget, and duplicate-content early stop
			if page.Kind == kindContent {
				r.walkPagination(u, page, seen, enqueue)
			}
			// GET-form expansion (C7): a form with method=GET is a
			// discovered parameterized endpoint the crawl would miss.
			// Login pages count too — their GET forms are surface, and
			// credential fields are never filled.
			if page.Kind == kindContent || page.Kind == kindShell || page.Kind == kindLogin {
				r.expandGETForms(u, page, seen, enqueue)
			}
			// follow only same-host page links; assets/external recorded not
			// fetched. WAF-empty pages yield links too (C7): a challenge
			// page that 200s with the real navigation is a dead end no more.
			// Enqueue through the same scope policy as the seeds: same
			// host, target's scheme, fragment stripped — a "#!" anchor
			// (bootstrap pattern) is the page itself, not a second fetch.
			if page.Kind == kindContent || page.Kind == kindShell || page.Kind == kindLogin || page.Kind == kindWAFEmpty {
				for _, l := range page.Links {
					if l.Kind != "page" || !l.Internal {
						continue
					}
					if lu := sameHostURL(u, l.Href); lu != nil {
						enqueue(lu)
					}
				}
			}
		}
	}

	bfs()
	// the dictionary pass runs once the link graph is exhausted: it is
	// how hidden-but-public pages surface at all
	if r.ctx.Err() == nil {
		r.probeDictionary(base, disallows, seen, enqueue)
	}
	bfs()
	return scripts, manifests
}

// disallowRe matches one robots.txt Disallow path (no wildcards).
var disallowRe = regexp.MustCompile(`(?im)^\s*Disallow:\s*(\S+)`)

// probeDictionary GETs the multi-stack dictionary plus robots.txt Disallow
// paths — the discovery pass for surfaces that are public but linked from
// nowhere. v3 C1: probe order robots extras → DETECTED stacks (the
// sniffer's verdict from the crawl) → general dirs → config paths → the
// remaining stacks' lists; every candidate is tried at root AND under the
// target's own subpath (/app/ target → /app/admin/ AND /admin/); candidates
// dedupe by request key (core.RequestKey — the same format the agent
// frontier uses) so no source double-spends the budget. Probes are plain
// GETs under the same rate/timeout/scope as the crawl; ONLY live responses
// are enqueued for the normal crawl (classify, digest, link-follow).
// Misses (404s, transport errors) leave no trace in the dump — the probe
// itself was the request.
func (r *Run) probeDictionary(base *url.URL, extras []string, seen map[string]bool, enqueue func(*url.URL)) {
	r.setStage("dictionary")
	budget := r.opts.DictProbes
	// generated routes (C7): SPA paths mined from the crawl join the
	// robots blocklist as the highest-value extras
	extras = append(extras, r.snapshotRoutes()...)
	bases := dictBases(base)
	tried := map[string]bool{} // core.RequestKey → dedupe across bases and sources
	probed := 0
	probe := func(path string) {
		for _, bp := range bases {
			if probed >= budget || r.ctx.Err() != nil {
				return
			}
			u, err := url.Parse(base.String())
			if err != nil {
				return
			}
			u.Path = bp + path
			u.RawQuery = ""
			key, kerr := core.RequestKey("GET", u.String())
			if kerr != nil {
				return
			}
			if tried[key] {
				continue
			}
			tried[key] = true
			if u.String() == base.String() || seen[u.String()] {
				continue // already crawled (or the target itself): deduped, no spend
			}
			probed++
			// NOTE: seen is only read here — enqueue owns the marking, and it
			// dedupes against the same map
			r.setCurrent(u.String())
			resp, err := r.client.Get(r.ctx, u.String(), r.baseHeaders())
			if err != nil || resp.Status >= 400 {
				continue // miss: the dump stays clean
			}
			enqueue(u)
		}
	}
	for _, p := range dictCandidates(extras, r.sniff.detected()) {
		if probed >= budget || r.ctx.Err() != nil {
			break
		}
		probe(p)
	}
	if r.ctx.Err() == nil {
		r.setStage("crawl") // round two consumes the discoveries
	}
}

// seedFromRobots harvests Sitemap: lines from robots.txt and pulls their
// <loc> entries directly (sitemaps are URL sources, not crawl targets —
// letting them into the queue stored them as waf-empty pages). Disallow
// paths come back as advisory candidates for the dictionary pass: the
// operator's own blocklist is the oldest hidden-path map there is.
func (r *Run) seedFromRobots(base *url.URL, enqueue func(*url.URL)) []string {
	robots, err := url.Parse(base.String())
	if err != nil {
		return nil
	}
	robots.Path = "/robots.txt"
	probe, err := r.client.Get(r.ctx, robots.String(), r.baseHeaders())
	if err != nil || probe.Status >= 400 {
		return nil
	}
	for _, m := range sitemapLineRe.FindAllStringSubmatch(probe.Body, 4) {
		sm := sameHostURL(base, m[1])
		if sm == nil {
			continue
		}
		r.harvestSitemap(sm, enqueue)
	}
	var out []string
	for _, m := range disallowRe.FindAllStringSubmatch(probe.Body, 20) {
		p := m[1]
		if p == "" || strings.ContainsAny(p, "*$") || !strings.HasPrefix(p, "/") {
			continue // wildcards and non-paths are not GETable candidates
		}
		out = append(out, p)
	}
	return out
}

// seedFromSitemap pulls <loc> URLs from /sitemap.xml (cap 200 entries).
func (r *Run) seedFromSitemap(base *url.URL, enqueue func(*url.URL)) {
	sm, err := url.Parse(base.String())
	if err != nil {
		return
	}
	sm.Path = "/sitemap.xml"
	r.harvestSitemap(sm, enqueue)
}

// harvestSitemap fetches one sitemap and enqueues its <loc> URLs.
func (r *Run) harvestSitemap(sm *url.URL, enqueue func(*url.URL)) {
	probe, err := r.client.Get(r.ctx, sm.String(), r.baseHeaders())
	if err != nil || probe.Status >= 400 {
		return
	}
	for _, m := range sitemapLocRe.FindAllStringSubmatch(probe.Body, 200) {
		if u := sameHostURL(sm, m[1]); u != nil {
			enqueue(u)
		}
	}
}

// fetchManifests pulls referenced PWA manifests at the end (cheap, off the
// critical path) and stores them as items.
func (r *Run) fetchManifests(manifests []string) {
	for _, m := range manifests {
		if r.ctx.Err() != nil {
			return
		}
		probe, err := r.client.Get(r.ctx, m, r.baseHeaders())
		if err != nil || probe.Status >= 400 {
			continue
		}
		r.addBytes(int64(len(probe.Body)))
		_ = r.store.SaveScrapeItem(r.id, "manifest", m, []byte(probe.Body))
	}
}

// savePage persists digest (+ optional gzip HTML); storage failures never
// kill the run — they are recorded and the crawl continues.
func (r *Run) savePage(p *Page, htmlGz []byte) {
	digest, err := json.Marshal(p)
	if err != nil {
		return
	}
	_ = r.store.SaveScrapePage(r.id, p.URL, p.Kind, p.Code, digest, htmlGz)
}

// ---- helpers --------------------------------------------------------------

// prefixKey is the first path segment — the per-prefix cap key that stops
// calendar/search-style URL explosions from eating the page budget.
func prefixKey(u *url.URL) string {
	p := u.Path
	if p == "" || p == "/" {
		return "/"
	}
	for i := 1; i < len(p); i++ {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return p // single-segment path: its own prefix
}

// pageParamRe matches the query keys a pagination walk follows.
var pageParamRe = regexp.MustCompile(`^(page|p|pg|offset|start|from|pagina|page_id)$`)

// walkPagination enqueues the next page of a paginated listing (C7): a
// content page carrying ?page=N&… walks to N+1, bounded by the run-level
// pagination budget (1/4 of the page budget) with duplicate-content early
// stop — a page whose text hash equals its predecessor's ends the chain.
func (r *Run) walkPagination(u *url.URL, page *Page, seen map[string]bool, enqueue func(*url.URL)) {
	q := u.Query()
	for _, k := range sortedQueryKeys(q) {
		if !pageParamRe.MatchString(k) {
			continue
		}
		n, err := strconv.Atoi(q.Get(k))
		if err != nil || n < 0 {
			continue
		}
		chain := prefixKey(u) + "?" + k
		r.mu.Lock()
		if prev, ok := r.lastSHA[chain]; ok && prev == page.TextSHA {
			// identical content to the previous page: the listing is done
			r.mu.Unlock()
			return
		}
		r.lastSHA[chain] = page.TextSHA
		r.pagUsed++
		over := r.pagUsed > r.pagBudget
		r.mu.Unlock()
		if over {
			return // pagination budget spent: the walk stops here
		}
		u2 := *u
		q2 := url.Values{}
		for k2, vs := range q {
			for _, v2 := range vs {
				if k2 == k && v2 == strconv.Itoa(n) {
					q2.Add(k2, strconv.Itoa(n+1))
				} else {
					q2.Add(k2, v2)
				}
			}
		}
		u2.RawQuery = q2.Encode()
		if !seen[u2.String()] {
			enqueue(&u2)
		}
		return // one chain per page
	}
}

// expandGETForms enqueues the parameterized endpoints GET forms reveal
// (C7): action URL + one benign dummy value per field. Password fields
// are never filled — the expansion discovers surface, not credentials.
func (r *Run) expandGETForms(u *url.URL, page *Page, seen map[string]bool, enqueue func(*url.URL)) {
	for _, f := range page.Forms {
		if !strings.EqualFold(strings.TrimSpace(f.Method), "get") {
			continue
		}
		target := u
		if action := strings.TrimSpace(f.Action); action != "" {
			a := sameHostURL(u, action)
			if a == nil {
				continue
			}
			target = a
		}
		q := url.Values{}
		for _, fld := range f.Fields {
			name := strings.TrimSpace(fld.Name)
			if name == "" {
				continue
			}
			if v := dummyValue(fld); v != "" {
				q.Set(name, v)
			}
		}
		if len(q) == 0 {
			continue
		}
		u2 := *target
		u2.RawQuery = q.Encode()
		if !seen[u2.String()] {
			enqueue(&u2)
		}
	}
}

// dummyValue picks a benign probe value for one form field.
func dummyValue(f Field) string {
	switch strings.ToLower(f.Type) {
	case "email":
		return "probe@example.com"
	case "number":
		return "1"
	case "tel":
		return "5558675309"
	case "date":
		return "2026-01-01"
	case "password":
		return "" // never fill credential fields
	default:
		return "zerqon-probe"
	}
}

// sortedQueryKeys is a deterministic query-key order for walks.
func sortedQueryKeys(q url.Values) []string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func gzBytes(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// Gunzip reverses gzBytes (export + page endpoint).
func Gunzip(b []byte) []byte {
	rd, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	var out bytes.Buffer
	_, _ = out.ReadFrom(rd)
	return out.Bytes()
}

// sha256s is the bundle staleness hash.
func sha256s(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
