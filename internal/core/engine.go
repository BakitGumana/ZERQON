package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ModuleCoverage records what one registry module did in a scan - the
// auditor mission's completeness picture (Session 8).
type ModuleCoverage struct {
	Name    string `json:"name"`
	Ran     bool   `json:"ran"`
	Error   bool   `json:"error,omitempty"`
	Skipped string `json:"skipped,omitempty"` // why it did not run
}

// HTTPDoer is the request interface modules use. Satisfied by
// internal/httpclient.Client (built by the CLI, not by core, to avoid an
// import cycle).
type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*Probe, error)
	Get(ctx context.Context, rawURL string, headers map[string]string) (*Probe, error)
}

// DirectDoer is optionally implemented by clients that can send WITHOUT
// the rate limiter. The brain's noise profiler uses it so measured timing
// is server latency, not the token bucket's pacing.
type DirectDoer interface {
	GetDirect(ctx context.Context, rawURL string) (*Probe, error)
}

// Module is one scan check. Modules emit candidates (via ModuleContext);
// the detection pipeline verifies them into findings.
type Module interface {
	Name() string
	MinMode() Mode
	Run(ctx context.Context, mc *ModuleContext) error
}

// TargetModelBuilder builds the per-scan target model (internal/brain).
type TargetModelBuilder interface {
	Profile(ctx context.Context, mc *ModuleContext, auth AuthModel) *TargetModel
}

// ProfileStore persists the target model for the console.
type ProfileStore interface {
	SaveProfile(scanID string, t *TargetModel) error
}

// ProfileLoader is the OPTIONAL read side of ProfileStore (satisfied by
// the storage Store via its GetProfile). The analyst→pentester handoff
// uses it to inherit the parent scan's target model.
type ProfileLoader interface {
	LoadProfile(scanID string) (*TargetModel, error)
}

// ReasonStore persists reasoning steps for the console.
type ReasonStore interface {
	AddReasoning(scanID, module, step, message string, data map[string]any) error
}

// Phased is optionally implemented by modules that must run in a specific
// order relative to others. Phase 0 = discovery (crawl, DNS, tech) - these
// feed Shared data that phase-1 modules (the probing checks) consume. Any
// module that does not implement Phased runs in phase 1.
type Phased interface {
	Phase() int
}

// modulePhase returns the module's phase (default 1). ModulePhase is the
// exported form (engine.Plan uses it for --dry-run output).
func ModulePhase(m Module) int {
	if p, ok := m.(Phased); ok {
		return p.Phase()
	}
	return 1
}

func modulePhase(m Module) int { return ModulePhase(m) }

// ModuleContext is the per-module handle: settings, scope, budget, client.
type ModuleContext struct {
	Settings *ScanSettings
	Scope    *Scope
	Bus      *EventBus
	Shared   *ScanShared
	Client   HTTPDoer
	Module   string
	Finder   FindingSink
	Assets   AssetSink
	Browser  BrowserRenderer // optional: renders checkpoint-walled fetches

	requests  int64
	encCycle  int32 // atomic: payload-encoding=all cycle
	pathCycle int32 // atomic: normalize-paths variant cycle
}

// AssetSink receives discovered assets.
type AssetSink interface {
	AddAsset(ctx context.Context, mc *ModuleContext, a Asset) error
}

// BrowserRenderer fetches a URL through a real browser. Bot-mitigation walls
// (Vercel, Cloudflare) bind their clearance to the answering client's TLS
// fingerprint - a solved cookie does not unblock the scan's HTTP client - so
// on a walled host the ONLY way a module sees the app is a real render.
// Modules never call it directly: FetchScoped falls back to it when a
// response is a checkpoint. Nil keeps the scan HTTP-only.
type BrowserRenderer interface {
	RenderPage(ctx context.Context, rawURL string) (status int, contentType string, body []byte, err error)
}

// NewModuleContext builds the per-module execution context.
func NewModuleContext(name string, s *ScanSettings, sc *Scope, b *EventBus, sh *ScanShared, c HTTPDoer, f FindingSink, a AssetSink) *ModuleContext {
	return &ModuleContext{Settings: s, Scope: sc, Bus: b, Shared: sh, Client: c, Module: name, Finder: f, Assets: a}
}

// CanRequest checks and consumes one request from the SCAN-WIDE budget,
// bumps both counters, and publishes a progress tick for the live console.
// The budget is shared across all modules: MaxRequests caps the whole scan,
// not each module individually. MaxRequests <= 0 means unlimited: requests
// are still counted (the live counter must stay truthful).
func (mc *ModuleContext) CanRequest(ctx context.Context) bool {
	total := int64(0)
	if mc.Shared != nil {
		total = mc.Shared.IncRequests()
	}
	atomic.AddInt64(&mc.requests, 1)
	if mc.Settings.MaxRequests > 0 && total > int64(mc.Settings.MaxRequests) {
		return false
	}
	if mc.Bus != nil && total%5 == 1 {
		// throttled tick: enough for a live counter without flooding the bus
		mc.Bus.Publish(Event{Kind: EventProgress, Module: mc.Module,
			Data: map[string]any{"requests": total}})
	}
	return true
}

// Requests returns how many budgeted requests this module has made so far.
func (mc *ModuleContext) Requests() int64 {
	return atomic.LoadInt64(&mc.requests)
}

// BudgetLeft returns remaining request budget; 0 means unlimited.
func (mc *ModuleContext) BudgetLeft() int64 {
	if mc.Settings.MaxRequests <= 0 || mc.Shared == nil {
		return 0
	}
	used := mc.Shared.TotalRequests()
	left := int64(mc.Settings.MaxRequests) - used
	if left < 0 {
		return 0
	}
	return left
}

// Baseline returns the shared control response for key, fetching it once
// via fetch when not cached. Modules probing the same URL+param reuse the
// same baseline instead of duplicating requests.
func (mc *ModuleContext) Baseline(key string, fetch func() (*Probe, error)) (*Probe, error) {
	if mc.Shared != nil {
		if p := mc.Shared.GetBaseline(key); p != nil {
			return p, nil
		}
	}
	p, err := fetch()
	if err != nil {
		return nil, err
	}
	if mc.Shared != nil {
		mc.Shared.PutBaseline(key, p)
	}
	return p, nil
}

// ParamPriority ranks parameter names by detection signal: high-signal
// names (id, q, search, file…) sort before generic ones.
func ParamPriority(name string) int {
	switch strings.ToLower(name) {
	case "id", "q", "query", "search", "s", "cat", "category", "page", "file",
		"path", "url", "next", "redirect", "redirect_uri", "user", "username",
		"email", "name", "msg", "message", "comment", "order", "sort", "filter":
		return 0
	default:
		return 1
	}
}

// Logf publishes a module progress event.
func (mc *ModuleContext) Logf(format string, args ...any) {
	if mc.Bus != nil {
		mc.Bus.Publish(Event{Kind: EventProgress, Module: mc.Module, Message: fmt.Sprintf(format, args...)})
	}
}

// AddAsset records a discovered asset.
func (mc *ModuleContext) AddAsset(ctx context.Context, a Asset) error {
	a.Source = mc.Module
	if mc.Assets != nil {
		return mc.Assets.AddAsset(ctx, mc, a)
	}
	return nil
}

// AddFinding submits a candidate to the verification pipeline.
func (mc *ModuleContext) AddFinding(ctx context.Context, cand *Candidate) error {
	cand.Module = mc.Module
	if cand.ID == "" {
		cand.ID = newUUID()
	}
	if mc.Finder != nil {
		return mc.Finder.AddFinding(ctx, mc, cand)
	}
	return nil
}

// EncodePayload applies the scan's payload encoding (--payload-encoding).
// With --waf-adapt, an escalated ladder level (raised when a WAF blocks a
// probe) overrides the configured encoding. "all" cycles every technique
// across successive calls so each probe goes out shaped differently.
func (mc *ModuleContext) EncodePayload(s string) string {
	if mc.Settings.WAFAdapt && mc.Shared != nil {
		if lvl := mc.Shared.CurEncodingLevel(); lvl > 0 {
			return EncodePayload(s, EncodingForLevel(lvl))
		}
	}
	mode := mc.Settings.PayloadEncoding
	switch mode {
	case EncNone, EncAll:
		if mode == EncAll {
			i := int(atomic.AddInt32(&mc.encCycle, 1)-1) % len(EncodeAllList)
			return EncodePayload(s, EncodeAllList[i])
		}
		return s
	default:
		return EncodePayload(s, mode)
	}
}

// ReportWAFBlock escalates the scan encoding ladder (waf-adapt).
func (mc *ModuleContext) ReportWAFBlock() {
	if mc.Shared != nil {
		mc.Shared.EscalateEncoding()
	}
}

// NextPathVariant cycles through --normalize-paths URL shapes.
func (mc *ModuleContext) NextPathVariant(rawURL string) string {
	if !mc.Settings.NormalizePaths {
		return rawURL
	}
	variants := PathVariants(rawURL)
	i := int(atomic.AddInt32(&mc.pathCycle, 1)-1) % len(variants)
	return variants[i]
}

// FetchScoped fetches a URL after checking scope. Use for target-host
// requests; third-party lookups (crt.sh, wayback) use the client directly.
//
// When the answer is a bot-mitigation checkpoint and a browser is wired, the
// page is rendered instead: the wall's clearance is bound to the answering
// client's TLS fingerprint, so cookies cannot carry the scan's HTTP stack
// through - only a real render can. Same-host URLs only: the renderer must
// never be pointed at third-party hosts the challenge page links to.
func (mc *ModuleContext) FetchScoped(ctx context.Context, url string) (*Probe, error) {
	if !mc.Scope.InScope(url) {
		return nil, ErrOutOfScope
	}
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("request budget exhausted")
	}
	probe, err := mc.Client.Get(ctx, url, nil)
	if err != nil || mc.Browser == nil {
		return probe, err
	}
	if DetectChallenge(probe.Status, probe.Headers, []byte(probe.Body)) == "" {
		return probe, nil
	}
	if !sameHost(url, mc.Settings.Target) {
		return probe, nil // third-party asset: the wall is not ours to solve
	}
	status, contentType, body, rerr := mc.Browser.RenderPage(ctx, url)
	if rerr != nil || status == 0 {
		return probe, nil // honest: the render failed, keep the wall response
	}
	if mc.Shared != nil {
		mc.Shared.IncRequests() // the render was a real request; count it
	}
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &Probe{Status: status, Headers: h, Body: string(body)}, nil
}

// sameHost reports whether a and b share a hostname (port ignored).
func sameHost(a, b string) bool {
	ha, erra := hostOf(a)
	hb, errb := hostOf(b)
	return erra == nil && errb == nil && ha != "" && strings.EqualFold(ha, hb)
}

func hostOf(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("no host")
	}
	return u.Hostname(), nil
}

// FetchScopedHeaders fetches a URL with extra request headers after checking
// scope. Use for probes that need Origin, Host, or similar header control.
func (mc *ModuleContext) FetchScopedHeaders(ctx context.Context, url string, headers map[string]string) (*Probe, error) {
	if !mc.Scope.InScope(url) {
		return nil, ErrOutOfScope
	}
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("request budget exhausted")
	}
	return mc.Client.Get(ctx, url, headers)
}

// FetchScopedForm POSTs a urlencoded form to an in-scope URL. Form-based
// probes (login/checkout forms discovered by the crawler) use this.
func (mc *ModuleContext) FetchScopedForm(ctx context.Context, rawURL string, form url.Values) (*Probe, error) {
	if !mc.Scope.InScope(rawURL) {
		return nil, ErrOutOfScope
	}
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("request budget exhausted")
	}
	return mc.Client.Do(ctx, "POST", rawURL, []byte(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
}

// NoRedirectDoer is optionally implemented by clients that can fetch without
// following redirects. Open-redirect checks need the raw 3xx response.
type NoRedirectDoer interface {
	GetNoRedirect(ctx context.Context, rawURL string, headers map[string]string) (*Probe, error)
}

// FetchNoRedirect fetches a URL in scope without following redirects.
// Falls back to a normal fetch if the client can't disable redirects.
func (mc *ModuleContext) FetchNoRedirect(ctx context.Context, url string, headers map[string]string) (*Probe, error) {
	if !mc.Scope.InScope(url) {
		return nil, ErrOutOfScope
	}
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("request budget exhausted")
	}
	if nrd, ok := mc.Client.(NoRedirectDoer); ok {
		return nrd.GetNoRedirect(ctx, url, headers)
	}
	return mc.Client.Get(ctx, url, headers)
}

// Engine orchestrates a scan: registry lookup, mode filtering, parallel
// execution, and event publication.
type Engine struct {
	Registry []Module
	Bus      *EventBus
	Finder   FindingSink
	Assets   AssetSink
	Client   HTTPDoer        // shared, rate-limited client
	Browser  BrowserRenderer // optional: renders checkpoint-walled fetches
	OOB      OOBRecorder     // optional out-of-band callback listener for all modules
	ScanID   string

	// lastRequests carries the most recent Run's scan-wide request count
	// (TotalRequests); the bench rig reads it for requests-per-finding.
	lastRequests int64

	// Reasoning layer hooks (all optional; runners wire them in).
	// Brain builds the per-scan target model between the discovery and
	// attack waves (implemented by internal/brain to avoid an import
	// cycle). Auth carries the result of the pre-scan login attempt.
	// ProfileStore/ReasonStore persist the model and reasoning steps for
	// the console's Target and Reasoning screens.
	Brain        TargetModelBuilder
	Auth         *AuthModel
	ProfileStore ProfileStore
	ReasonStore  ReasonStore

	// ModuleDeadline bounds one module's wall time so a wedged module can
	// never keep the whole scan running forever. Zero = default (20 min).
	ModuleDeadline time.Duration
	// StopGrace is how long a module may take to exit after the scan is
	// cancelled before it is abandoned. Zero = default (4s).
	StopGrace time.Duration
}

// Hard bounds for module execution: the deadline is a catastrophic-wedge
// guard (legit modules finish far sooner), the stop grace keeps Stop
// responsive even when a module ignores cancellation.
const (
	defaultModuleDeadline = 20 * time.Minute
	defaultStopGrace      = 4 * time.Second
)

// runModuleBounded runs one module with hard bounds. When the scan context
// is cancelled, a module that does not exit within stopGrace is abandoned
// (its goroutine may leak) instead of holding the scan open. The wall-clock
// deadline covers wedges no cancellation can reach.
func runModuleBounded(ctx context.Context, m Module, mc *ModuleContext, deadline, stopGrace time.Duration) error {
	mctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	ch := make(chan error, 1)
	go func() {
		// a panicking module must never kill the whole scan process
		defer func() {
			if r := recover(); r != nil {
				log.Printf("module %s panicked: %v\n%s", m.Name(), r, debug.Stack())
				ch <- fmt.Errorf("module panicked: %v", r)
			}
		}()
		ch <- m.Run(mctx, mc)
	}()
	select {
	case err := <-ch:
		return err
	case <-mctx.Done():
		if ctx.Err() != nil {
			// scan stopped: give the module a moment to notice, then move on
			select {
			case err := <-ch:
				return err
			case <-time.After(stopGrace):
				return fmt.Errorf("module did not stop within %v - abandoned", stopGrace)
			}
		}
		return fmt.Errorf("module exceeded its %v deadline - abandoned", deadline)
	}
}

// Run executes every module applicable to the settings' mode in parallel,
// bounded by settings.Concurrency.
func (e *Engine) Run(ctx context.Context, settings *ScanSettings) (*ScanResult, error) {
	if err := settings.Valid(); err != nil {
		return nil, err
	}
	var scope *Scope
	var err error
	if len(settings.ScopeAllow) > 0 || len(settings.ScopeDeny) > 0 {
		// workspace patterns (C9): deny wins over allow; the seed host is
		// not implicitly included unless an allow entry names it
		scope, err = NewScopeFromPatterns(settings.ScopeAllow, settings.ScopeDeny, settings.ScopeSubdomains, settings.EnforceScope)
	} else {
		scope, err = NewScope(settings.Target, true, settings.EnforceScope)
	}
	if err != nil {
		return nil, err
	}
	id := e.ScanID
	if id == "" {
		id = newUUID()
	}
	result := &ScanResult{
		ID:           id,
		Target:       settings.Target,
		Mode:         string(settings.Mode),
		Mission:      string(settings.Mission),
		ParentScanID: settings.ParentScanID,
		Status:       "running",
		StartedAt:    now(),
	}
	e.Bus.Publish(Event{Kind: EventScanStart, ScanID: id, Message: settings.Target})
	e.watchReasoning(ctx, id)

	allowed := map[string]bool{}
	if len(settings.Modules) > 0 {
		for _, m := range settings.Modules {
			allowed[m] = true
		}
	}

	var mods []Module
	for _, m := range e.Registry {
		if modeRank(m.MinMode()) > modeRank(settings.Mode) {
			continue
		}
		if len(allowed) > 0 && !allowed[m.Name()] {
			continue
		}
		mods = append(mods, m)
	}

	shared := NewScanShared()
	shared.OOB = e.OOB

	// Analyst → Pentester handoff (Session 7): a child run INHERITS the
	// parent's persisted target model - noise profile, filter profiles,
	// parameter semantics - and skips re-profiling entirely, so its
	// probes start calibrated from the first request. The focus manifest
	// (the findings this run was sent to exploit) is published so the
	// live stream shows the run's orders.
	handoffInherited := false
	if settings.ParentScanID != "" {
		if pl, ok := e.ProfileStore.(ProfileLoader); ok {
			if parent, lerr := pl.LoadProfile(settings.ParentScanID); lerr == nil && parent != nil {
				parent.AssetContext = settings.AssetContext
				shared.SetBrain(parent)
				handoffInherited = true
				msg := "handoff · target model inherited from " + settings.ParentScanID
				if len(settings.ParentScanID) >= 8 {
					msg = "handoff · target model inherited from " + settings.ParentScanID[:8]
				}
				e.Bus.Publish(Event{Kind: EventProfile, ScanID: id, Module: "brain",
					Message: msg,
					Data:    map[string]any{"parent_scan_id": settings.ParentScanID, "focus": settings.FocusFindings}})
			} else if lerr != nil {
				log.Printf("engine: handoff: parent model unavailable: %v", lerr)
			}
		}
		if len(settings.FocusFindings) > 0 {
			names := make([]string, 0, len(settings.FocusFindings))
			for _, f := range settings.FocusFindings {
				names = append(names, f.Title)
			}
			e.Bus.Publish(Event{Kind: EventScanStart, ScanID: id, Module: "brain",
				Message: "focus · " + strings.Join(names, " · ")})
		}
	}

	lim := settings.Concurrency
	if lim < 1 {
		lim = 1
	}
	// Two-phase execution: discovery modules (phase 0 - crawl, DNS, tech)
	// complete BEFORE probing modules (phase 1) start, so Shared carries the
	// discovered URLs/params/forms/JS the probing modules need.
	var wave0, wave1 []Module
	for _, m := range mods {
		if modulePhase(m) == 0 {
			wave0 = append(wave0, m)
		} else {
			wave1 = append(wave1, m)
		}
	}

	// module states for the live rail: queued -> running -> done/error
	states := map[string]string{}
	var stMu sync.Mutex
	setState := func(name, s string) {
		stMu.Lock()
		states[name] = s
		stMu.Unlock()
	}
	for _, m := range mods {
		setState(m.Name(), "queued")
	}
	snapStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-snapStop:
				return
			case <-ticker.C:
				stMu.Lock()
				snap := make(map[string]string, len(states))
				for k, v := range states {
					snap[k] = v
				}
				stMu.Unlock()
				e.Bus.Publish(Event{Kind: EventModulesSnapshot, ScanID: id,
					Data: map[string]any{"modules": snap}})
			}
		}
	}()
	defer close(snapStop)

	moduleDeadline := e.ModuleDeadline
	if moduleDeadline <= 0 {
		moduleDeadline = defaultModuleDeadline
	}
	stopGrace := e.StopGrace
	if stopGrace <= 0 {
		stopGrace = defaultStopGrace
	}
	runWave := func(wave []Module) {
		sem := make(chan struct{}, lim)
		done := make(chan struct{}, len(wave))
		for _, m := range wave {
			sem <- struct{}{}
			go func(m Module) {
				defer func() { <-sem; done <- struct{}{} }()
				mc := NewModuleContext(m.Name(), settings, scope, e.Bus, shared, e.Client, e.Finder, e.Assets)
				mc.Browser = e.Browser
				setState(m.Name(), "running")
				e.Bus.Publish(Event{Kind: EventModuleStart, ScanID: id, Module: m.Name()})
				if err := runModuleBounded(ctx, m, mc, moduleDeadline, stopGrace); err != nil {
					setState(m.Name(), "error")
					e.Bus.Publish(Event{Kind: EventModuleError, ScanID: id, Module: m.Name(), Message: err.Error()})
				} else {
					setState(m.Name(), "done")
					e.Bus.Publish(Event{Kind: EventModuleDone, ScanID: id, Module: m.Name()})
				}
			}(m)
		}
		for range wave {
			<-done
		}
	}
	runWave(wave0)

	// Between the discovery and attack waves, build the target model: the
	// brain classifies discovered parameters (free), profiles target noise
	// (~5 requests), and records the auth picture. Attack modules read the
	// model instead of guessing; the console renders it in the Target tab.
	// Handoff runs skip this - they inherited the parent's model above.
	if e.Brain != nil && ctx.Err() == nil && !handoffInherited {
		e.buildTargetModel(ctx, settings, scope, shared, id)
	}

	runWave(wave1)

	// wave1 modules add intel, filter profiles and parameters after the
	// model was first saved between the waves - re-save so the persisted
	// profile reflects the FULL scan, not just the between-waves snapshot.
	if e.ProfileStore != nil && shared.Brain() != nil {
		if err := e.ProfileStore.SaveProfile(id, shared.Brain()); err != nil {
			log.Printf("engine: persist profile (final): %v", err)
		}
	}

	result.Requests = shared.TotalRequests()

	// Module coverage (Session 8): what every registry module did in this
	// scan - ran, errored, or skipped WITH its reason. This is the
	// auditor mission's completeness picture and it goes into the scan
	// metadata for the report's coverage section.
	if len(e.Registry) > 0 {
		stMu.Lock()
		snap := make(map[string]string, len(states))
		for k, v := range states {
			snap[k] = v
		}
		stMu.Unlock()
		cov := make([]ModuleCoverage, 0, len(e.Registry))
		for _, m := range e.Registry {
			c := ModuleCoverage{Name: m.Name()}
			if modeRank(m.MinMode()) > modeRank(settings.Mode) {
				c.Skipped = "mode gate (" + string(m.MinMode()) + " above " + string(settings.Mode) + ")"
			} else if len(allowed) > 0 && !allowed[m.Name()] {
				c.Skipped = "excluded by user module set"
			} else {
				switch snap[m.Name()] {
				case "done":
					c.Ran = true
				case "error":
					c.Error = true
				default:
					c.Skipped = "not executed"
				}
			}
			cov = append(cov, c)
		}
		if b, jerr := json.Marshal(cov); jerr == nil {
			if result.Settings == nil {
				result.Settings = map[string]string{}
			}
			result.Settings["coverage"] = string(b)
		}
	}

	// Crawl reachability (v4 C3, H-09/H-15): discovered parameters vs
	// parameters the scan actually exercised. "No params reachable" is a
	// first-class scan outcome, published as an event and attached to the
	// result - silence about an unprobed surface is how scans lie.
	if b := shared.Brain(); b != nil && len(b.Params) > 0 {
		var reach struct {
			Discovered int      `json:"discovered"`
			Exercised  int      `json:"exercised"`
			Unprobed   []string `json:"unprobed,omitempty"`
		}
		reach.Discovered = len(b.Params)
		exercised := map[string]bool{}
		// exercised set: candidates carry (url, kind); a param is exercised
		// when a candidate's URL carries it as a query key or its Kind names it
		type reachSink interface{ ReachabilityEntries() []ReachEntry }
		if rs, ok := e.Finder.(reachSink); ok {
			cands := rs.ReachabilityEntries()
			for _, p := range b.Params {
				for _, c := range cands {
					if c.URL == "" {
						continue
					}
					sameEndpoint := strings.HasPrefix(c.URL, p.URL) || strings.HasPrefix(p.URL, c.URL)
					if sameEndpoint && (strings.Contains(c.Kind, p.Name) || queryHas(c.URL, p.Name)) {
						exercised[p.URL+"|"+p.Name] = true
						break
					}
				}
			}
		}
		reach.Exercised = len(exercised)
		for _, p := range b.Params {
			if !exercised[p.URL+"|"+p.Name] {
				reach.Unprobed = append(reach.Unprobed, p.URL+" ["+p.In+"] "+p.Name+" ("+string(p.Role)+")")
			}
		}
		if b, jerr := json.Marshal(reach); jerr == nil {
			if result.Settings == nil {
				result.Settings = map[string]string{}
			}
			result.Settings["reachability"] = string(b)
		}
		msg := fmt.Sprintf("reachability: %d/%d discovered parameters exercised by probes", reach.Exercised, reach.Discovered)
		if reach.Exercised == 0 && reach.Discovered > 0 {
			msg += " - NO parameters were probed: findings from param-driven modules are NOT expected this scan"
		} else if len(reach.Unprobed) > 0 {
			msg += fmt.Sprintf(" (%d unprobed)", len(reach.Unprobed))
		}
		e.Bus.Publish(Event{Kind: EventReachability, ScanID: id, Module: "engine", Message: msg,
			Data: map[string]any{"discovered": reach.Discovered, "exercised": reach.Exercised, "unprobed": reach.Unprobed}})
	}

	// A cancelled context means the user stopped the scan; keep partial
	// results but report the honest status.
	if ctx.Err() != nil {
		result.Status = "cancelled"
	} else {
		result.Status = "completed"
	}
	result.FinishedAt = now()
	result.Requests = shared.TotalRequests()
	e.lastRequests = shared.TotalRequests()
	e.Bus.Publish(Event{Kind: EventScanFinish, ScanID: id, Message: result.Status})
	return result, nil
}

// TotalRequests reports the request count of the most recent Run (0 before
// the first run). The bench rig uses it for requests-per-finding.
func (e *Engine) TotalRequests() int64 { return e.lastRequests }

// queryHas reports whether the URL's query string carries the param name.
func queryHas(rawURL, name string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	_, ok := u.Query()[name]
	return ok
}

// buildTargetModel runs the brain between the discovery and attack waves
// and publishes/persists the result.
func (e *Engine) buildTargetModel(ctx context.Context, settings *ScanSettings, scope *Scope, shared *ScanShared, scanID string) {
	mc := NewModuleContext("brain", settings, scope, e.Bus, shared, e.Client, nil, nil)
	auth := AuthModel{}
	if e.Auth != nil {
		auth = *e.Auth
	}
	model := e.Brain.Profile(ctx, mc, auth)
	if model == nil {
		return
	}
	// impact economics (Session 3b): the workspace's asset-value context
	// joins the model so chains/reports phrase impact against what the
	// target holds
	model.AssetContext = settings.AssetContext
	shared.SetBrain(model)
	e.Bus.Publish(Event{Kind: EventProfile, ScanID: scanID, Module: "brain",
		Message: "target model ready", Data: map[string]any{"model": model}})
	if e.ProfileStore != nil {
		if err := e.ProfileStore.SaveProfile(scanID, model); err != nil {
			log.Printf("engine: persist profile: %v", err)
		}
	}
}

// watchReasoning persists reasoning events for the console while the scan
// runs; stops when ctx is cancelled.
func (e *Engine) watchReasoning(ctx context.Context, scanID string) {
	if e.ReasonStore == nil {
		return
	}
	sub := e.Bus.Subscribe(512)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-sub:
				if !ok {
					return
				}
				if ev.Kind != EventReasoning {
					continue
				}
				step, _ := ev.Data["step"].(string)
				if err := e.ReasonStore.AddReasoning(scanID, ev.Module, step, ev.Message, ev.Data); err != nil {
					log.Printf("engine: persist reasoning: %v", err)
				}
			}
		}
	}()
}

func modeRank(m Mode) int {
	switch m {
	case ModePassive:
		return 0
	case ModeSafe:
		return 1
	case ModeActive:
		return 2
	case ModeAggressive, ModeRoast:
		return 3
	}
	return 99
}
