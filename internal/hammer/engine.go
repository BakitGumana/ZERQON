package hammer

// HAMMER — the ffuf-capable fuzzing engine (v4.5, plan zerqon-v45-hammer).
// Operator-driven brute tooling: defaults match ffuf (-t 40, -rate 0 =
// unlimited), the operator owns the throttle. Results are content-
// discovery records stored per job; promotion to a finding is an explicit
// per-result action (never automatic).
//
// Request templates are parsed through the stdlib transport (the ffuf
// model — parse, not raw sockets); the raw-socket transport stays with
// the smuggling module.

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Keyword is a named replacement token bound to one wordlist. The default
// is "FUZZ"; custom keywords come from -w file:KEYWORD.
type Keyword string

// The canonical default keyword (ffuf's FUZZ).
const DefaultKeyword Keyword = "FUZZ"

// KV is one header (order preserved).
type KV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Template is the request template. Keywords appear literally anywhere —
// URL, headers, body, or a raw request blob.
type Template struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Headers []KV   `json:"headers,omitempty"`
	Body    string `json:"body,omitempty"`
	// Raw is a full HTTP/1.1 request (ffuf -request). When UseRaw is set,
	// keyword replacement runs over the raw text and the result is parsed
	// with the stdlib (http.ReadRequest) — never raw sockets.
	Raw    string `json:"raw,omitempty"`
	UseRaw bool   `json:"use_raw,omitempty"`
}

// Wordlist is one keyword-bound word list.
type Wordlist struct {
	Keyword Keyword  `json:"keyword"`
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Words   []string `json:"words"`
}

// Mode is the input combination strategy.
type Mode string

const (
	ModeSniper      Mode = "sniper"      // word × every keyword position, one at a time
	ModePitchfork   Mode = "pitchfork"   // list i feeds keyword i, stops at shortest
	ModeClusterbomb Mode = "clusterbomb" // cartesian product
)

// Rule is one matcher/filter. All rules are ANDed. Scopes alias ffuf's
// flags: status (-mc), size (-fs), words (-fw), lines (-fl), regex (-mr),
// time (-mt). size/words/lines accept "n" or a "min-max" range.
// status_class ("2xx".."5xx") and "calib" (the compound class+size-band
// auto-calibration filter -ac emits) are internal extensions.
type Rule struct {
	Scope  string `json:"scope"`
	Value  string `json:"value"`
	Action string `json:"action"` // match | filter
}

// StopRules are the ffuf stop switches (-sa / -sf / -se).
type StopRules struct {
	AllErrors   bool `json:"all_errors,omitempty"`   // -sa: stop on any error response
	FiftyErrors bool `json:"fifty_errors,omitempty"` // -sf: stop when >95% of responses are server errors
	Spurious    bool `json:"spurious,omitempty"`     // -se: stop on spurious (scattered) errors
}

// MaxComboTotal caps planned requests (ffuf's large-run notice, hardened
// into a refusal).
const MaxComboTotal = 2_000_000

// MaxRecursionRuns is a defensive cap on total recursive sub-runs — the
// depth cap is the real control, this only stops pathological fan-outs.
const MaxRecursionRuns = 200

// Job is one configured fuzz run.
type Job struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	Target            string        `json:"target"`
	Template          Template      `json:"template"`
	Wordlists         []Wordlist    `json:"wordlists"`
	Mode              Mode          `json:"mode"`
	Rules             []Rule        `json:"rules"`
	Extensions        []string      `json:"extensions,omitempty"` // -e
	AutoCalibrate     bool          `json:"autocalibrate"`        // -ac
	Recursion         bool          `json:"recursion,omitempty"`  // -recursion
	RecursionDepth    int           `json:"recursion_depth,omitempty"`
	RecursionStrategy string        `json:"recursion_strategy,omitempty"` // "" | default | redirect
	Threads           int           `json:"threads"`                      // -t, default 40
	Rate              float64       `json:"rate"`                         // -rate, 0 = unlimited
	Delay             time.Duration `json:"delay,omitempty"`              // -p
	Timeout           time.Duration `json:"timeout"`                      // per-request, default 10s
	FollowRedirects   bool          `json:"follow_redirects"`             // -r
	HTTP2             bool          `json:"http2,omitempty"`              // -http2 (ALPN upgrade is attempted regardless, ffuf parity)
	Proxy             string        `json:"proxy,omitempty"`              // -x
	ReplayProxy       string        `json:"replay_proxy,omitempty"`       // -replay-proxy: matched results re-sent for capture
	ClientCert        string        `json:"client_cert,omitempty"`        // -cert
	ClientKey         string        `json:"client_key,omitempty"`         // -key
	Insecure          bool          `json:"insecure,omitempty"`           // -k
	MaxTime           time.Duration `json:"max_time,omitempty"`           // -maxtime: whole run
	MaxTimeJob        time.Duration `json:"max_time_job,omitempty"`       // -maxtime-job: per runOnce (matters under recursion)
	Stop              StopRules     `json:"stop,omitempty"`
	ScanID            string        `json:"scan_id,omitempty"` // promotion target
}

// Result is one request's outcome.
type Result struct {
	Position int                `json:"position"` // input order
	URL      string             `json:"url"`
	Input    map[Keyword]string `json:"input"`
	Status   int                `json:"status"`
	Size     int                `json:"size"`
	Words    int                `json:"words"`
	Lines    int                `json:"lines"`
	TimeMS   int64              `json:"time_ms"`
	Matched  bool               `json:"matched"` // survived the filters
	Excerpt  string             `json:"excerpt,omitempty"`
	Location string             `json:"location,omitempty"` // 3xx target (redirect-recursion + console)
	// Error is set for transport-level failures (refused, reset, timeout).
	// Such results carry Status 0 and stream to the live console like ffuf's
	// error lines; they are records of an attempt, never findings.
	Error string `json:"error,omitempty"`
}

// runState is the shared live state across the run and its recursive
// sub-runs: progress counters plus the stop switches.
type runState struct {
	done      atomic.Int64 // completed attempts (responses + transport errors)
	matched   atomic.Int64
	errors    atomic.Int64 // transport-level errors (timeouts, refused, reset)
	serverErr atomic.Int64 // 5xx responses
	successes atomic.Int64
	stopped   atomic.Bool
	cancel    context.CancelFunc
}

// Engine executes one job. Results stream through OnResult as they land
// (the caller batches/stores); Progress is polled for the console.
type Engine struct {
	Job      Job
	OnResult func(Result)
	// OnError streams transport failures (Status 0, Error set) so the live
	// console shows the attempt — the progress counters already include it.
	OnError func(Result)

	calibFilters []Rule // generated by -ac before the run
	state        runState
	total        int64 // planned requests (combos × extensions)
}

// Progress is the console's live counter tuple.
func (e *Engine) Progress() (total, done, matched, errors int64) {
	return e.total, e.state.done.Load(), e.state.matched.Load(),
		e.state.errors.Load() + e.state.serverErr.Load()
}

// Stopped reports whether a stop condition (-sa/-sf/-se) fired during Run.
func (e *Engine) Stopped() bool { return e.state.stopped.Load() }

// Plan validates the job's inputs (wordlists, mode, caps) and returns the
// planned request count without running — launch-time validation for the
// API and CLI.
func (j *Job) Plan() (int, error) {
	combos, err := j.planCombos()
	if err != nil {
		return 0, err
	}
	return len(combos), nil
}

// mergeWordlists collapses lists that bind the same keyword into one list:
// first-seen order is preserved and duplicate words are dropped. Running
// several lists against a single FUZZ position is one merged wordlist, not
// colliding keyword bindings (which would silently re-issue identical
// requests). Distinct keywords stay separate for pitchfork/clusterbomb.
func mergeWordlists(lists []Wordlist) []Wordlist {
	if len(lists) < 2 {
		return lists
	}
	merged := make([]Wordlist, 0, len(lists))
	at := map[Keyword]int{}
	for _, wl := range lists {
		i, ok := at[wl.Keyword]
		if !ok {
			at[wl.Keyword] = len(merged)
			merged = append(merged, wl)
			continue
		}
		seen := make(map[string]bool, len(merged[i].Words))
		for _, w := range merged[i].Words {
			seen[w] = true
		}
		for _, w := range wl.Words {
			if !seen[w] {
				seen[w] = true
				merged[i].Words = append(merged[i].Words, w)
			}
		}
		// keep the merged entry identifiable when every source was named
		if merged[i].Name == "" {
			merged[i].Name = wl.Name
		}
	}
	return merged
}

// planCombos materializes the input combinations for the job's mode, with
// the extension matrix (ffuf -e) expanded in: every combo is re-issued with
// every keyword value suffixed by each extension; the empty extension
// preserves the original combo. Returns flat single-request combos.
func (j *Job) planCombos() ([]map[Keyword]string, error) {
	j.Wordlists = mergeWordlists(j.Wordlists)
	if len(j.Wordlists) == 0 {
		return nil, fmt.Errorf("hammer: no wordlists bound")
	}
	for _, wl := range j.Wordlists {
		if len(wl.Words) == 0 {
			return nil, fmt.Errorf("hammer: wordlist %q is empty", wl.Name)
		}
	}
	var combos []map[Keyword]string
	switch j.Mode {
	case ModeSniper:
		wl := j.Wordlists[0]
		for _, w := range wl.Words {
			for _, kw := range keywordsOf(j) {
				combos = append(combos, map[Keyword]string{kw: w})
			}
		}
	case ModePitchfork:
		shortest := len(j.Wordlists[0].Words)
		for _, wl := range j.Wordlists {
			if len(wl.Words) < shortest {
				shortest = len(wl.Words)
			}
		}
		for i := 0; i < shortest; i++ {
			combo := map[Keyword]string{}
			for _, wl := range j.Wordlists {
				combo[wl.Keyword] = wl.Words[i%len(wl.Words)]
			}
			combos = append(combos, combo)
		}
	case ModeClusterbomb:
		total := 1
		for _, wl := range j.Wordlists {
			total *= len(wl.Words)
		}
		if total > MaxComboTotal {
			return nil, fmt.Errorf("hammer: clusterbomb total %d exceeds the %d cap — narrow the wordlists", total, MaxComboTotal)
		}
		idx := make([]int, len(j.Wordlists))
		for {
			combo := map[Keyword]string{}
			for wi, wl := range j.Wordlists {
				combo[wl.Keyword] = wl.Words[idx[wi]]
			}
			combos = append(combos, combo)
			// odometer increment
			carry := true
			for wi := len(j.Wordlists) - 1; wi >= 0 && carry; wi-- {
				idx[wi]++
				if idx[wi] < len(j.Wordlists[wi].Words) {
					carry = false
				} else {
					idx[wi] = 0
				}
			}
			if carry {
				break
			}
		}
	default:
		return nil, fmt.Errorf("hammer: unknown mode %q", j.Mode)
	}
	// extensions: word × extension matrix (applied to every keyword value,
	// matching ffuf's -e behavior of re-issuing each word per extension)
	if len(j.Extensions) > 0 {
		exts := append([]string{""}, j.Extensions...)
		expanded := make([]map[Keyword]string, 0, len(combos)*len(exts))
		for _, combo := range combos {
			for _, ext := range exts {
				if ext == "" {
					expanded = append(expanded, combo)
					continue
				}
				cm := make(map[Keyword]string, len(combo))
				for k, v := range combo {
					cm[k] = v + ext
				}
				expanded = append(expanded, cm)
			}
		}
		combos = expanded
	}
	if len(combos) > MaxComboTotal {
		return nil, fmt.Errorf("hammer: planned total %d exceeds the %d cap — narrow the wordlists", len(combos), MaxComboTotal)
	}
	return combos, nil
}

// keywordsOf returns the distinct keywords bound on the job (sniper mode
// iterates word × every position).
func keywordsOf(j *Job) []Keyword {
	seen := map[Keyword]bool{}
	var out []Keyword
	for _, wl := range j.Wordlists {
		if !seen[wl.Keyword] {
			seen[wl.Keyword] = true
			out = append(out, wl.Keyword)
		}
	}
	return out
}

// applyTemplate substitutes keywords into the template (or the parsed raw
// request) and returns the concrete request inputs. base is the URL
// template for the top-level run, or a discovered path for recursion.
func (j *Job) applyTemplate(base string, combo map[Keyword]string) (method, u string, headers []KV, body string) {
	replace := func(s string) string {
		for k, v := range combo {
			s = strings.ReplaceAll(s, string(k), v)
		}
		return s
	}
	if j.Template.UseRaw && strings.TrimSpace(j.Template.Raw) != "" {
		return j.applyRaw(base, replace(j.Template.Raw))
	}
	method = strings.ToUpper(strings.TrimSpace(j.Template.Method))
	if method == "" {
		method = http.MethodGet
	}
	u = replace(base)
	for _, h := range j.Template.Headers {
		headers = append(headers, KV{Name: replace(h.Name), Value: replace(h.Value)})
	}
	body = replace(j.Template.Body)
	return method, u, headers, body
}

// applyRaw parses a keyword-substituted raw HTTP/1.1 request with the
// stdlib (ffuf's -request model: parse, not raw sockets). A relative
// target resolves against the job base; an explicit Host header wins over
// the base's host.
func (j *Job) applyRaw(base, raw string) (string, string, []KV, string) {
	// split head from body at the first blank line: http.ReadRequest only
	// surfaces a body when Content-Length is present, and ffuf -request
	// files don't always carry it
	head, body := raw, ""
	for _, sep := range []string{"\r\n\r\n", "\n\n"} {
		if i := strings.Index(raw, sep); i >= 0 {
			head, body = raw[:i], raw[i+len(sep):]
			break
		}
	}
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head + "\r\n\r\n")))
	if err != nil {
		// malformed raw request: fall back to the base URL untouched
		return http.MethodGet, base, nil, ""
	}
	defer req.Body.Close()

	u := base
	if req.URL.IsAbs() {
		u = req.URL.String()
	} else if bu, perr := url.Parse(base); perr == nil {
		host := req.Host
		if host == "" {
			host = bu.Host
		}
		if req.URL.RequestURI() != "" {
			u = bu.Scheme + "://" + host + req.URL.RequestURI()
		}
	}
	var headers []KV
	for name, vals := range req.Header {
		for _, v := range vals {
			headers = append(headers, KV{Name: name, Value: v})
		}
	}
	sort.Slice(headers, func(i, k int) bool { return headers[i].Name < headers[k].Name })
	return req.Method, u, headers, body
}

// Run executes the job: plan, calibrate, fan out workers, stream results,
// then recurse into matched directories/redirects while depth and the
// wall clocks allow. Results also flow to OnResult as they land.
func (e *Engine) Run(ctx context.Context) ([]Result, error) {
	combos, err := e.Job.planCombos()
	if err != nil {
		return nil, err
	}
	e.total = int64(len(combos))
	client, err := e.client()
	if err != nil {
		return nil, err
	}
	if e.Job.MaxTimeJob > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.Job.MaxTimeJob)
		defer cancel()
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.state.cancel = cancel

	if e.Job.AutoCalibrate {
		// calibration failures never kill the run (ffuf -ac semantics)
		if filters, cerr := e.calibrate(runCtx, client); cerr == nil && len(filters) > 0 {
			e.calibFilters = filters
		}
	}

	results := e.runOnce(runCtx, client, e.Job.Template.URL, combos)

	// recursion (-recursion): matched directory/redirect responses spawn
	// sub-runs at depth+1 with the same combos, until the depth cap.
	if e.Job.Recursion && e.Job.RecursionDepth > 0 {
		frontier := results
		runs := 0
		for depth := 1; depth <= e.Job.RecursionDepth; depth++ {
			if runCtx.Err() != nil || e.state.stopped.Load() {
				break
			}
			var next []Result
			for _, p := range frontier {
				if !p.Matched || runs >= MaxRecursionRuns {
					continue
				}
				child := e.childBase(p)
				if child == "" {
					continue
				}
				runs++
				next = append(next, e.runOnce(runCtx, client, child, combos)...)
			}
			if len(next) == 0 {
				break
			}
			results = append(results, next...)
			frontier = next
		}
	}
	return results, nil
}

// childBase derives the next recursion template from a matched result:
// strategy "redirect" follows 3xx Location targets; the default strategy
// recurses into directory-shaped paths (trailing /).
func (e *Engine) childBase(p Result) string {
	if len(e.Job.Wordlists) == 0 {
		return ""
	}
	kw := string(e.Job.Wordlists[0].Keyword)
	switch e.Job.RecursionStrategy {
	case "redirect":
		if p.Status < 300 || p.Status > 399 || p.Location == "" {
			return ""
		}
		ref, err := url.Parse(p.Location)
		if err != nil {
			return ""
		}
		base, err := url.Parse(p.URL)
		if err != nil {
			return ""
		}
		return strings.TrimSuffix(base.ResolveReference(ref).String(), "/") + "/" + kw
	default:
		if !strings.HasSuffix(p.URL, "/") {
			return ""
		}
		return strings.TrimSuffix(p.URL, "/") + "/" + kw
	}
}

// runOnce fans one round of combos at baseURL through the worker pool and
// returns the surviving results.
func (e *Engine) runOnce(ctx context.Context, client *http.Client, baseURL string, combos []map[Keyword]string) []Result {
	limiter := newRateLimiter(e.Job.Rate)
	sem := make(chan struct{}, max(1, e.Job.Threads))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []Result

	worker := func(idx int, combo map[Keyword]string) {
		defer wg.Done()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			return
		}
		limiter.wait(ctx) // no-op unless -rate > 0
		if e.Job.Delay > 0 {
			select {
			case <-time.After(e.Job.Delay):
			case <-ctx.Done():
				return
			}
		}
		if ctx.Err() != nil || e.state.stopped.Load() {
			return
		}
		method, u, headers, body := e.Job.applyTemplate(baseURL, combo)
		req, rerr := http.NewRequestWithContext(ctx, method, u, strings.NewReader(body))
		if rerr != nil {
			e.state.errors.Add(1)
			e.state.done.Add(1)
			if e.OnError != nil {
				e.OnError(Result{Position: idx, Input: combo, URL: u, Error: rerr.Error()})
			}
			e.checkStop()
			return
		}
		for _, h := range headers {
			if h.Name != "" {
				req.Header.Set(h.Name, h.Value)
			}
		}
		start := time.Now()
		resp, rerr := client.Do(req)
		elapsed := time.Since(start)
		if rerr != nil {
			e.state.errors.Add(1)
			e.state.done.Add(1)
			if e.OnError != nil {
				e.OnError(Result{
					Position: idx, Input: combo, URL: u,
					TimeMS: elapsed.Milliseconds(), Error: rerr.Error(),
				})
			}
			e.checkStop()
			return
		}
		buf := readBody(resp)
		r := Result{
			Position: idx,
			Input:    combo,
			URL:      u,
			Status:   resp.StatusCode,
			Size:     len(buf),
			Words:    len(strings.Fields(string(buf))),
			Lines:    strings.Count(string(buf), "\n") + 1,
			TimeMS:   elapsed.Milliseconds(),
		}
		if r.Status >= 300 && r.Status < 400 {
			r.Location = resp.Header.Get("Location")
		}
		resp.Body.Close()
		if r.Status >= 500 {
			e.state.serverErr.Add(1)
		} else {
			e.state.successes.Add(1)
		}
		r.Matched = e.evaluate(r, buf)
		if r.Matched {
			e.state.matched.Add(1)
			r.Excerpt = excerpt(buf)
			if e.Job.ReplayProxy != "" {
				e.replay(method, u, headers, body)
			}
		}
		e.state.done.Add(1)
		mu.Lock()
		all = append(all, r)
		mu.Unlock()
		if e.OnResult != nil {
			e.OnResult(r)
		}
		e.checkStop()
	}

	for i, combo := range combos {
		if ctx.Err() != nil || e.state.stopped.Load() {
			break
		}
		wg.Add(1)
		go worker(i, combo)
	}
	wg.Wait()
	return all
}

// checkStop evaluates the stop switches (-sa/-sf/-se) after every attempt
// and cancels the run context when one fires. Later workers observe the
// cancellation and the dispatch loop stops reaping new work.
func (e *Engine) checkStop() {
	s := &e.state
	if s.stopped.Load() {
		return
	}
	stop := false
	switch {
	case e.Job.Stop.AllErrors && s.errors.Load()+s.serverErr.Load() > 0:
		stop = true // -sa: any error response ends the run
	case e.Job.Stop.FiftyErrors && s.done.Load() >= 20 &&
		s.serverErr.Load()*100 > s.done.Load()*95:
		stop = true // -sf: >95% server errors after a real sample
	case e.Job.Stop.Spurious && s.errors.Load() > 0 && s.successes.Load() >= 5:
		stop = true // -se: errors scattered among successes
	}
	if stop && s.stopped.CompareAndSwap(false, true) && s.cancel != nil {
		s.cancel()
	}
}

// replay re-sends a matched request through the replay proxy
// (ffuf -replay-proxy): fire-and-forget, failures swallowed — replay is a
// capture aid, never a gate.
func (e *Engine) replay(method, u string, headers []KV, body string) {
	pu, err := url.Parse(e.Job.ReplayProxy)
	if err != nil {
		return
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: e.requestTimeout(),
	}
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		return
	}
	for _, h := range headers {
		if h.Name != "" {
			req.Header.Set(h.Name, h.Value)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

// client builds the run's HTTP client: shared transport with the thread
// count as per-host idle pool, proxy, client certs, -k insecure, ALPN
// HTTP/2 (like ffuf's Go transport), and redirect handling.
func (e *Engine) client() (*http.Client, error) {
	tlsCfg := &tls.Config{InsecureSkipVerify: e.Job.Insecure} // -k
	if e.Job.ClientCert != "" && e.Job.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(e.Job.ClientCert, e.Job.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("hammer: client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	tr := &http.Transport{
		MaxIdleConnsPerHost: max(1, e.Job.Threads),
		ForceAttemptHTTP2:   true, // ALPN upgrade like ffuf's transport; -http2 kept for flag parity
		TLSClientConfig:     tlsCfg,
	}
	if e.Job.Proxy != "" {
		pu, perr := url.Parse(e.Job.Proxy)
		if perr != nil {
			return nil, fmt.Errorf("hammer: proxy %q: %w", e.Job.Proxy, perr)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	client := &http.Client{Transport: tr, Timeout: e.requestTimeout()}
	if !e.Job.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // ffuf default: don't follow
		}
	}
	return client, nil
}

func (e *Engine) requestTimeout() time.Duration {
	if e.Job.Timeout > 0 {
		return e.Job.Timeout
	}
	return 10 * time.Second
}

// evaluate applies the job's rules (ANDed) + the calibration filters:
// every match rule must hold and no filter rule may hit.
func (e *Engine) evaluate(r Result, body []byte) bool {
	rules := append(e.Job.Rules, e.calibFilters...)
	if len(rules) == 0 {
		return true // no rules: everything matches (ffuf default)
	}
	for _, rule := range rules {
		ok := ruleApplies(rule, r, body)
		if rule.Action == "match" && !ok {
			return false
		}
		if rule.Action == "filter" && ok {
			return false
		}
	}
	return true
}

func ruleApplies(rule Rule, r Result, body []byte) bool {
	switch rule.Scope {
	case "status":
		for _, s := range strings.Split(rule.Value, ",") {
			if code := atoi(s); code == r.Status {
				return true
			}
		}
		return false
	case "status_class":
		return classOf(r.Status) == strings.ToLower(strings.TrimSpace(rule.Value))
	case "calib":
		// auto-calibration compound filter: "class=4xx,size=21-28" —
		// the response is noise when BOTH the status class and the body
		// size band match the calibration shape
		class, band := "", "0-0"
		for _, part := range strings.Split(rule.Value, ",") {
			if strings.HasPrefix(part, "class=") {
				class = strings.TrimPrefix(part, "class=")
			}
			if strings.HasPrefix(part, "size=") {
				band = strings.TrimPrefix(part, "size=")
			}
		}
		return classOf(r.Status) == class && inRange(r.Size, band)
	case "size":
		return inRange(r.Size, rule.Value)
	case "words":
		return inRange(r.Words, rule.Value)
	case "lines":
		return inRange(r.Lines, rule.Value)
	case "regex":
		re, err := regexp.Compile(rule.Value)
		if err != nil {
			return false
		}
		return re.Match(body)
	case "time":
		return r.TimeMS >= timeValueMS(rule.Value)
	default:
		return false
	}
}

func atoi(s string) int {
	n := 0
	fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n
}

// inRange accepts "1500" (exact) or "1275-1725" (band).
func inRange(val int, spec string) bool {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexByte(spec, '-'); i > 0 {
		return val >= atoi(spec[:i]) && val <= atoi(spec[i+1:])
	}
	return val == atoi(spec)
}

func classOf(code int) string { return fmt.Sprintf("%dxx", code/100) }

func timeValueMS(s string) int64 {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ToLower(s), "ms", ""))
	var n int64
	fmt.Sscanf(s, "%d", &n)
	if strings.HasSuffix(s, "s") {
		n *= 1000
	}
	return n
}

// calibrate (ffuf -ac) fires 3 requests with random keyword values before
// the run and derives auto-filters from the noise shape: same status class
// and body size within ±15% of the calibration median. Failures here are
// non-fatal — the run proceeds uncalibrated.
func (e *Engine) calibrate(ctx context.Context, client *http.Client) ([]Rule, error) {
	type shape struct{ status, size int }
	var shapes []shape
	for i := 0; i < 3; i++ {
		if ctx.Err() != nil {
			break
		}
		vals := map[Keyword]string{}
		for _, kw := range keywordsOf(&e.Job) {
			vals[kw] = fmt.Sprintf("zqcal%d-%x", i, rand.Int63())
		}
		_, calURL, _, _ := e.Job.applyTemplate(e.Job.Template.URL, vals)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, calURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		buf := readBody(resp)
		resp.Body.Close()
		shapes = append(shapes, shape{status: resp.StatusCode, size: len(buf)})
	}
	if len(shapes) == 0 {
		return nil, fmt.Errorf("hammer: calibration fetches failed")
	}
	sizes := make([]int, 0, len(shapes))
	for _, s := range shapes {
		sizes = append(sizes, s.size)
	}
	sort.Ints(sizes)
	median := sizes[len(sizes)/2]
	class := classOf(shapes[len(shapes)/2].status)
	// ONE compound rule: a response is noise only when it matches the
	// calibration shape on BOTH dimensions (same status class AND body
	// size within ±15% of the median). Two independent rules would let
	// the size band swallow real hits of a different status class.
	floor, ceil := 0, 0
	if median > 0 {
		floor = median * 85 / 100
		ceil = median * 115 / 100
	}
	return []Rule{{
		Scope:  "calib",
		Value:  fmt.Sprintf("class=%s,size=%d-%d", class, floor, ceil),
		Action: "filter",
	}}, nil
}

// readBody drains a response body with the 2 MiB analysis cap.
func readBody(resp *http.Response) []byte {
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return buf
}

// excerpt is the matched-result preview shown in the console. Redaction
// of credential-shaped content happens at promotion time in the finding
// pipeline; the record itself keeps the raw head.
func excerpt(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// rateLimiter paces request starts when -rate > 0: each taker reserves the
// next slot before sleeping, so concurrent workers don't pile up.
type rateLimiter struct {
	rate float64
	last time.Time
	mu   sync.Mutex
}

func newRateLimiter(rate float64) *rateLimiter {
	return &rateLimiter{rate: rate, last: time.Now()}
}

func (r *rateLimiter) wait(ctx context.Context) {
	if r.rate <= 0 {
		return
	}
	r.mu.Lock()
	interval := time.Duration(float64(time.Second) / r.rate)
	next := r.last.Add(interval)
	now := time.Now()
	if next.After(now) {
		r.last = next
		r.mu.Unlock()
		select {
		case <-time.After(next.Sub(now)):
		case <-ctx.Done():
		}
		return
	}
	r.last = now
	r.mu.Unlock()
}

// hashCombo is the stable per-combo dedupe key (used by the storage layer).
func hashCombo(vals map[Keyword]string) string {
	h := fnv.New64a()
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte(k + "=" + vals[Keyword(k)] + "|"))
	}
	return fmt.Sprintf("%016x", h.Sum64())
}
