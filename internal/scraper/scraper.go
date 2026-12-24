// Package scraper implements the standalone website scraper: a read-only,
// same-host crawler that dumps everything a target exposes - page digests,
// raw HTML, JS-bundle intelligence, and the same-host API surface - into a
// browsable, exportable archive.
//
// Contract (docs/scraper-plan.md):
//   - GET requests only (plus an opt-in OPTIONS probe). Write tests are
//     emitted as a probe PLAN for the operator to fire in the Repeater;
//     the scraper itself never mutates target state. The phase-gate test
//     asserts zero non-GET requests leave the process.
//   - Same-site only. Same-host pages plus same registrable-domain scripts
//     (a hosted platform's CDN bundle) are fetched; foreign hosts are
//     fingerprinted and recorded, but never contacted.
//   - One active scrape per console (singleton manager, like session
//     capture); cancellable; partial results survive a stop because pages
//     and items are persisted as they are captured.
//
// One run has three stages:
//
//	A: crawl pages  (digest + gzip HTML, classified per page)
//	B: mine bundles (literals, secrets, source maps, fingerprints, chunks)
//	C: probe same-host APIs (walk, params, schemas, permission map, plan)
package scraper

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Options are the operator-tunable limits for one scrape. Zero values
// normalize to the plan's defaults. Harvest is a pointer so the API can
// distinguish "unset" (default ON) from an explicit opt-out.
// CollectionSpec enumerates one item list and captures per-item views -
// the pattern behind list pages like an exam databank: a <select> holds
// the items, and each view template (with {id}/{label} substituted)
// becomes one fetched, classified, harvested page.
type CollectionSpec struct {
	Select string            `json:"select"` // name/id of the list <select>
	Views  map[string]string `json:"views"`  // kind -> URL template
}

type Options struct {
	MaxPages       int              `json:"max_pages"`           // 1..500, default 50
	MaxTotalMB     int              `json:"max_total_mb"`        // hard byte ceiling, default 200
	PagesPerPrefix int              `json:"pages_per_prefix"`    // per-prefix page cap (1..100, default 20)
	RawHTML        bool             `json:"raw_html"`            // store gzip'd HTML per page (default on)
	ProbeAPIs      bool             `json:"probe_apis"`          // Stage C: same-host API walk (default on)
	ProbeParams    bool             `json:"probe_params"`        // limit/skip/fields variants on 200 paths
	ProbeOpts      bool             `json:"probe_options"`       // opt-in OPTIONS Allow probe (default off)
	DumpAPIs       *bool            `json:"dump_apis,omitempty"` // dump openly readable collections (default on)
	DumpCap        int              `json:"dump_cap"`            // max rows per entity (100..20000, default 2000)
	Harvest        *bool            `json:"harvest,omitempty"`   // harvest pass (default on)
	DownloadFiles  bool             `json:"download_files"`      // opt-in document downloads (default off)
	Collections    []CollectionSpec `json:"collections,omitempty"`
	DictProbes     int              `json:"dict_probes"` // Stage A dictionary GETs (10..300, default 120)
	// Browser is the optional rendered fallback for bot-mitigation walls.
	// Nil keeps the run HTTP-only (CLI/tests); the console wires a real
	// browser so a challenge page is retried with the app it hides.
	Browser BrowserFetcher `json:"-"`
}

// normalize fills defaults and clamps extremes so a bad request cannot
// disable every cap.
func (o Options) normalize() Options {
	if o.MaxPages <= 0 {
		o.MaxPages = 50
	}
	if o.MaxPages > 500 {
		o.MaxPages = 500
	}
	if o.MaxTotalMB <= 0 {
		o.MaxTotalMB = 200
	}
	if o.MaxTotalMB > 1024 {
		o.MaxTotalMB = 1024
	}
	if o.PagesPerPrefix <= 0 {
		o.PagesPerPrefix = pagesPerPrefix
	}
	if o.PagesPerPrefix > pagesPerPrefixMax {
		o.PagesPerPrefix = pagesPerPrefixMax
	}
	if o.DictProbes <= 0 {
		o.DictProbes = dictProbesDefault
	}
	if o.DictProbes < dictProbesMin {
		o.DictProbes = dictProbesMin
	}
	if o.DictProbes > dictProbesMax {
		o.DictProbes = dictProbesMax
	}
	if o.DumpCap <= 0 {
		o.DumpCap = 2000
	}
	if o.DumpCap < 100 {
		o.DumpCap = 100
	}
	if o.DumpCap > 20000 {
		o.DumpCap = 20000
	}
	return o
}

// harvestOn reports whether the harvest pass should run (default on).
func (o Options) harvestOn() bool { return o.Harvest == nil || *o.Harvest }

// dumpOn reports whether the dump stage should run (default on).
func (o Options) dumpOn() bool { return o.DumpAPIs == nil || *o.DumpAPIs }

// Stage caps from the locked plan. They are constants, not options: the
// caps are the safety story, and the tests assert them.
const (
	// Stage A
	defaultMaxPages   = 50
	maxPagesHardCap   = 500
	pagesPerPrefix    = 20 // per path-prefix, stops calendar/search explosions (option up to 100)
	pagesPerPrefixMax = 100
	paginationShare   = 4        // pagination may spend 1/4 of the page budget (C7)
	maxHTMLPerPage    = 2 << 20  // 2 MB of raw HTML stored per page
	shellMaxBody      = 64 << 10 // hosted SPA shells carry large inline config/analytics; the marker+text checks do the real work
	wafEmptyText      = 512      // "200 with no text" = WAF/bot page, not an empty site
	maxRouterPaths    = 40       // SPA routes mined per run (C7)
	// Stage B
	maxBundles     = 20      // entry + discovered chunks
	maxMapProbes   = 20      // .map attempts
	maxBundleBytes = 4 << 20 // read cap per bundle (hosted SPA bundles routinely exceed 2 MB)
	maxConfigLeaks = 200     // client config/secret records per run (A)
	// Stage C
	maxAPIPaths     = 25 // one GET per candidate path
	maxParamsPerPth = 4  // param variants per responding path
	maxParamProbes  = 40 // total param GETs
	// Stage A dictionary (v3 C1): one GET per common path - hidden-but-
	// public pages (an admin panel, a backup dir, a debug script) are
	// linked from nowhere, so no crawl or sitemap can find them. Budget is
	// an operator option (Options.DictProbes): multi-stack lists + subpath
	// expansion need far more than the old flat 50.
	dictProbesDefault = 120
	dictProbesMin     = 10
	dictProbesMax     = 300
	// Stage A harvest: what one run may record. Caps are the safety
	// story; the tests assert them.
	maxTablesPerPage  = 20
	maxRowsPerTable   = 50
	maxColsPerRow     = 12
	maxCellLen        = 200
	maxHarvestRows    = 500  // table rows across the run
	maxHarvestRecords = 1000 // harvest items across the run (all kinds)
	maxFileCatalog    = 200  // cataloged documents
	maxDocDownloads   = 20   // opt-in document downloads per run
	maxDocDownloadMB  = 20   // per-file download cap
	maxKVPerPage      = 20   // label:value findings per page
	maxSelectOptions  = 2000 // options captured per <select> (real lists run 1900+)
	maxListItems      = 5000 // list-item harvest records per run
	maxCollectionHits = 500  // per-item view fetches per run (items × views)
	// seeds always fetched: target, robots.txt, sitemap.xml, manifest.json
)

// stackSniffer collects light stack fingerprints from every crawled
// response - headers, body markers, link suffixes - so the dictionary pass
// can lead with the DETECTED stack instead of burning its budget on a
// flat, PHP-weighted list (v3 C1: a Node target used to score zero hits).
// It is deliberately cheap: substring checks only, no parsing.
type stackSniffer struct {
	mu   sync.Mutex
	hits map[string]int
}

func (s *stackSniffer) bump(stack string) {
	if s.hits == nil {
		s.hits = map[string]int{}
	}
	s.hits[stack]++
}

// observe folds one crawled response into the fingerprint.
func (s *stackSniffer) observe(h http.Header, body []byte, links []Link) {
	s.mu.Lock()
	defer s.mu.Unlock()
	powered := strings.ToLower(h.Get("X-Powered-By"))
	server := strings.ToLower(h.Get("Server"))
	switch {
	case strings.Contains(powered, "php"):
		s.bump("php")
	case strings.Contains(powered, "asp.net"):
		s.bump("aspnet")
	case strings.Contains(powered, "express"), strings.Contains(powered, "next.js"):
		s.bump("node")
	case strings.Contains(powered, "servlet"), strings.Contains(powered, "jsp"):
		s.bump("java")
	}
	if strings.Contains(server, "iis") || strings.Contains(server, "asp.net") || h.Get("X-AspNet-Version") != "" {
		s.bump("aspnet")
	}
	for _, c := range h.Values("Set-Cookie") {
		if strings.Contains(strings.ToLower(c), "phpsessid") {
			s.bump("php")
		}
	}
	lb := strings.ToLower(string(body))
	for _, m := range []struct {
		sub   string
		stack string
	}{
		{"wp-content", "php"}, {"wp-json", "php"}, {"wp-login", "php"},
		{"__next_data__", "node"}, {"/_next/", "node"}, {"__nuxt", "node"},
		{"jsessionid", "java"}, {".jsp", "java"},
		{"csrfmiddlewaretoken", "python"}, {"werkzeug", "python"}, {"flask", "python"},
	} {
		if strings.Contains(lb, m.sub) {
			s.bump(m.stack)
		}
	}
	for _, l := range links {
		if strings.HasSuffix(strings.ToLower(l.Href), ".php") {
			s.bump("php")
		}
	}
}

// detected returns stacks with at least one hit, most hits first, name as
// the deterministic tiebreak - the dictionary pass probes matched lists in
// exactly this order.
func (s *stackSniffer) detected() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	type hit struct {
		stack string
		n     int
	}
	var out []hit
	for k, n := range s.hits {
		if n > 0 {
			out = append(out, hit{k, n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].stack < out[j].stack
	})
	res := make([]string, 0, len(out))
	for _, h := range out {
		res = append(res, h.stack)
	}
	return res
}

// Status is a live snapshot of the active (or last) scrape. The UI polls it.
type Status struct {
	Status       string                    `json:"status"`          // none | running | finished | stopped | failed
	Stage        string                    `json:"stage,omitempty"` // crawl | bundles | apis
	ScrapeID     string                    `json:"scrape_id,omitempty"`
	Target       string                    `json:"target,omitempty"`
	PagesFound   int                       `json:"pages_found"`
	PagesDone    int                       `json:"pages_done"`
	BundlesDone  int                       `json:"bundles_done"`
	APIPathsDone int                       `json:"api_paths_done"`
	RowsDumped   int64                     `json:"rows_dumped"`
	Bytes        int64                     `json:"bytes"`
	Current      string                    `json:"current,omitempty"` // URL in flight
	Started      *time.Time                `json:"started_at,omitempty"`
	Elapsed      float64                   `json:"elapsed_seconds"`
	StopWhy      string                    `json:"stop_why,omitempty"` // operator | budget | error
	Blocked      string                    `json:"blocked,omitempty"`  // bot-mitigation vendor (vercel/cloudflare/…)
	Coverage     map[string]PrefixCoverage `json:"coverage,omitempty"` // per top-level prefix (C7)
}

// PrefixCoverage is one top-level path prefix's discovery ratio (C7):
// fetched vs known - the coverage bars the console render.
type PrefixCoverage struct {
	Fetched int `json:"fetched"`
	Known   int `json:"known"`
}

// ErrScrapeRunning is returned by Start when a scrape is already active;
// the web layer maps it to 409.
var ErrScrapeRunning = errors.New("a scrape is already running - stop it first")

// Manager is the console's single active scrape. It persists incrementally
// through the Store so a stop or crash keeps partial results.
type Manager struct {
	mu     sync.Mutex
	active *Run
	store  *storage.Store
}

// NewManager builds the scrape manager over an open store.
func NewManager(st *storage.Store) *Manager { return &Manager{store: st} }

// Start launches a scrape against target. Settings carries transport and
// auth configuration (rate, UA, cookie, bearer) built by the web layer.
func (m *Manager) Start(target, workspaceID string, opts Options, settings *ScrapeSettings) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.stat.Status == "running" {
		return m.active.snapshotLocked(), ErrScrapeRunning
	}
	t := strings.TrimSpace(target)
	if t == "" {
		return Status{}, fmt.Errorf("need a target")
	}
	run, err := newRun(m.store, t, workspaceID, opts.normalize(), settings)
	if err != nil {
		return Status{}, err
	}
	m.active = run
	go run.run()
	return run.snapshotLocked(), nil
}

// Status returns the active scrape's snapshot (or "none").
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return Status{Status: "none"}
	}
	return m.active.snapshotLocked()
}

// Stop cancels the active scrape; partial results are kept and the status
// becomes "stopped" with stop_why=operator. Stopping a finished scrape is
// a no-op.
func (m *Manager) Stop() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return Status{Status: "none"}
	}
	m.active.stop("operator")
	return m.active.snapshotLocked()
}

// Run is one scrape execution. All mutable state lives behind mu; the
// stage goroutines only touch it through the small helpers below.
type Run struct {
	id              string
	target          string // normalized base URL
	host            string // lowercase hostname - the same-host boundary
	wsID            string
	opts            Options
	store           *storage.Store
	client          *httpclient.Client         // carries the operator's session (cookie), if any
	anonClient      *httpclient.Client         // never carries the session - the anonymous walk
	authCookie      string                     // present? drives the permission-map re-walk
	bearer          string                     // optional Authorization: Bearer value (memory-only)
	headers         map[string]string          // extra operator session headers (memory-only)
	browser         BrowserFetcher             // rendered fallback for bot-mitigation walls
	challengeStreak int                        // consecutive challenged responses
	blockedBy       string                     // vendor of the wall that stopped us, if any
	sniff           stackSniffer               // stack fingerprints from crawled responses (dict order)
	headIDs         []string                   // app ids mined from page heads + inline state (reconn)
	headPrefixes    []string                   // API prefixes mined from page heads (beacons, reconn)
	configLeaks     []ConfigLeak               // client config/secret values mined (reconn A)
	configOrigins   []string                   // vendor origins mined from configs (fingerprint feed)
	seenConfig      map[string]bool            // config leak dedupe (key+value)
	appID           string                     // resolved BaaS app id (bundle anchor > head intel)
	findingScanID   string                     // scan id exposure findings land under (default: scrape id)
	router          map[string]bool            // SPA routes mined from page markup (C7)
	coverage        map[string]*PrefixCoverage // per top-level prefix (C7)
	lastSHA         map[string]string          // pagination early-stop: chain key → last page SHA (C7)
	pagUsed         int                        // pagination requests spent (C7)
	pagBudget       int                        // = MaxPages / paginationShare (C7)
	cancel          context.CancelFunc
	ctx             context.Context

	mu   sync.Mutex
	stat Status
}

// snapshotLocked copies the current status (caller holds m.mu or r.mu).
func (r *Run) snapshotLocked() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stat
	if s.Started != nil {
		s.Elapsed = time.Since(*s.Started).Seconds()
	}
	if len(r.coverage) > 0 {
		s.Coverage = make(map[string]PrefixCoverage, len(r.coverage))
		for p, c := range r.coverage {
			if c != nil {
				s.Coverage[p] = *c
			}
		}
	}
	return s
}

// noteKnown records a URL as discovered under its top-level prefix (C7).
func (r *Run) noteKnown(u *url.URL) {
	p := prefixKey(u)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.coverage == nil {
		r.coverage = map[string]*PrefixCoverage{}
	}
	c := r.coverage[p]
	if c == nil {
		c = &PrefixCoverage{}
		r.coverage[p] = c
	}
	c.Known++
}

// noteFetched records one successful fetch under its prefix (C7).
func (r *Run) noteFetched(u *url.URL) {
	p := prefixKey(u)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.coverage == nil {
		r.coverage = map[string]*PrefixCoverage{}
	}
	c := r.coverage[p]
	if c == nil {
		c = &PrefixCoverage{}
		r.coverage[p] = c
	}
	c.Fetched++
}

func (r *Run) setStage(stage string) {
	r.mu.Lock()
	r.stat.Stage = stage
	r.mu.Unlock()
}

func (r *Run) setCurrent(url string) {
	r.mu.Lock()
	r.stat.Current = url
	r.mu.Unlock()
}

func (r *Run) stop(why string) {
	r.mu.Lock()
	if r.stat.Status == "running" {
		r.stat.StopWhy = why
	}
	r.mu.Unlock()
	r.cancel()
}

// block records a bot-mitigation wall as its own terminal state. It is not
// an "error" (nothing broke) and not "finished" (nothing was scanned): the
// campaign is blind and must say so.
func (r *Run) block(vendor string) {
	r.mu.Lock()
	if r.stat.Status == "running" {
		r.stat.Status = "blocked"
		r.stat.Blocked = vendor
		r.stat.StopWhy = "bot-mitigation (" + vendor + ")"
	}
	r.mu.Unlock()
	r.cancel()
}
