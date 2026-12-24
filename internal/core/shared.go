package core

import (
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ScanShared is scratch space modules use to share discoveries within one
// scan (e.g. crawl feeds discovered URLs/params to the injection modules).
type ScanShared struct {
	mu        sync.Mutex
	pages     map[string]bool
	params    map[string][]string // url path -> parameter names
	forms     map[string][]string // POST form action -> field names
	js        map[string]bool     // in-scope <script src> URLs
	requests  int64               // atomic: total budgeted requests across modules
	encLevel  int32               // atomic: waf-adapt escalation ladder index
	baselines map[string]*Probe   // url|param -> shared control response
	techs     map[string]bool     // technology fingerprints (recon tech module)
	samples   map[string]string   // url|param -> observed sample value (crawl)
	brain     *TargetModel        // per-scan target model (internal/brain fills it)
	OOB       OOBRecorder         // nil unless --oob-domain configured
}

// OOBHit is one out-of-band callback (implemented by the oob listener).
type OOBHit struct {
	ID     string
	Source string
	Detail string
	At     time.Time
}

// OOBRecorder is the out-of-band callback lookup (oob.Listener).
type OOBRecorder interface {
	PollOOB(id string) []OOBHit
}

// EscalateEncoding bumps the waf-adapt ladder after a blocked probe.
func (s *ScanShared) EscalateEncoding() {
	atomic.AddInt32(&s.encLevel, 1)
}

// CurEncodingLevel returns the current ladder index.
func (s *ScanShared) CurEncodingLevel() int {
	return int(atomic.LoadInt32(&s.encLevel))
}

// baseline cache: modules probing the same URL+param reuse one control
// response instead of refetching it.
func (s *ScanShared) GetBaseline(key string) *Probe {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.baselines[key]
}

func (s *ScanShared) PutBaseline(key string, p *Probe) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baselines == nil {
		s.baselines = map[string]*Probe{}
	}
	s.baselines[key] = p
}

// forms: POST form actions -> field names, fed by the crawler to the
// form-probing modules.
func (s *ScanShared) AddForm(action string, names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forms == nil {
		s.forms = map[string][]string{}
	}
	s.forms[action] = append(s.forms[action], names...)
}

// Forms returns a snapshot of discovered POST forms.
func (s *ScanShared) Forms() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]string{}
	for k, v := range s.forms {
		out[k] = append([]string{}, v...)
	}
	return out
}

// jsFiles: in-scope <script src> URLs, fed to the js_analysis module.
func (s *ScanShared) AddJS(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.js == nil {
		s.js = map[string]bool{}
	}
	s.js[u] = true
}

// JSList returns a snapshot of discovered JS file URLs.
func (s *ScanShared) JSList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.js))
	for u := range s.js {
		out = append(out, u)
	}
	return out
}

// vendorChunkRe matches build-plumbing bundles: framework, polyfills,
// webpack glue, vendored node modules. They almost never carry app
// secrets - route/page chunks do.
var vendorChunkRe = regexp.MustCompile(`(?i)(webpack|polyfills?|framework|vendors?|node_modules|runtime~)`)

// PrioritizeJS dedupes the discovered bundles and orders them
// deterministically: app code first (alphabetical), vendor plumbing last.
// The discovery list lives in a Go map - its iteration order is RANDOMIZED
// per call, and a truncation over a random order made every run analyze a
// different random sample of the site's bundles: the same scan found an
// exposed API key once and then "lost" it on the re-run.
func PrioritizeJS(files []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(files))
	for _, f := range files {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		vi, vj := vendorChunkRe.MatchString(out[i]), vendorChunkRe.MatchString(out[j])
		if vi != vj {
			return !vi // app code first
		}
		return out[i] < out[j]
	})
	return out
}

// IncRequests bumps the scan-wide request counter and returns the new total.
func (s *ScanShared) IncRequests() int64 {
	return atomic.AddInt64(&s.requests, 1)
}

// TotalRequests returns the scan-wide request count so far.
func (s *ScanShared) TotalRequests() int64 {
	return atomic.LoadInt64(&s.requests)
}

func NewScanShared() *ScanShared {
	return &ScanShared{pages: map[string]bool{}, params: map[string][]string{}}
}

func (s *ScanShared) AddPage(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[u] = true
}

func (s *ScanShared) AddParams(u string, names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.params[u]
	for _, n := range names {
		m = append(m, n)
	}
	s.params[u] = m
}

// Pages returns a snapshot of discovered URLs.
func (s *ScanShared) Pages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.pages))
	for u := range s.pages {
		out = append(out, u)
	}
	return out
}

// AddTech records one technology fingerprint for the target model.
func (s *ScanShared) AddTech(name string) {
	if name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.techs == nil {
		s.techs = map[string]bool{}
	}
	s.techs[name] = true
}

// AddParamSample records an observed param VALUE from a crawled URL, so
// the brain classifies parameters by shape, not name alone (id=42 vs
// token=<hex> classify very differently).
func (s *ScanShared) AddParamSample(u, name, value string) {
	if name == "" || value == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.samples == nil {
		s.samples = map[string]string{}
	}
	key := u + "|" + name
	if _, ok := s.samples[key]; !ok {
		s.samples[key] = value
	}
}

// ParamSamples returns observed url|param -> sample value.
func (s *ScanShared) ParamSamples() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.samples))
	for k, v := range s.samples {
		out[k] = v
	}
	return out
}

// Techs returns the discovered technology names, sorted.
func (s *ScanShared) Techs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.techs))
	for t := range s.techs {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Params returns a snapshot of url -> parameter names.
func (s *ScanShared) Params() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]string, len(s.params))
	for k, v := range s.params {
		out[k] = append([]string{}, v...)
	}
	return out
}
