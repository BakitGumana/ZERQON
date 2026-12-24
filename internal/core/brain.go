package core

import "sync"

// The Target Model is the scanner's per-scan mental map of the target:
// what it runs, how auth works, what each parameter means, and how noisy
// its responses are. Discovery modules fill it in; attack modules read it
// to form hypotheses instead of guessing. Types live in core (ScanShared
// carries the model); the profiling logic lives in internal/brain.

// ParamRole is what a parameter appears to DO, inferred from its name,
// value shape, and observed responses. Attack modules key off the role:
// an object-id gets IDOR logic, a sort/order param gets injection logic,
// a redirect/url param gets open-redirect logic.
type ParamRole string

const (
	RoleObjectID ParamRole = "object-id" // identifies a stored record
	RoleSearch   ParamRole = "search"    // free-text query into a lookup
	RoleSort     ParamRole = "sort"      // column/order directive
	RoleRedirect ParamRole = "redirect"  // navigation target
	RoleFile     ParamRole = "file"      // path/file reference
	RoleEmail    ParamRole = "email"     // email address
	RoleUserRef  ParamRole = "user-ref"  // username/user reference
	RolePaging   ParamRole = "paging"    // page/offset/limit
	RoleFilter   ParamRole = "filter"    // category/tag/filter
	RoleTemplate ParamRole = "template"  // view/template/layout picker
	RoleLanguage ParamRole = "language"  // locale/lang
	RoleToken    ParamRole = "token"     // session/token-ish value
	RoleBoolean  ParamRole = "boolean"   // show/hide/flag
	RoleNumeric  ParamRole = "numeric"   // plain number, no stronger idea
	RoleFreeText ParamRole = "free-text" // anything else
)

// ParamSem is one parameter's inferred semantics with the reasoning that
// produced it, so the console can show WHY the scanner thinks what it
// thinks.
type ParamSem struct {
	URL   string    `json:"url"`  // endpoint carrying the param
	Name  string    `json:"name"` // parameter name
	In    string    `json:"in"`   // query | form | path
	Role  ParamRole `json:"role"`
	Why   string    `json:"why"`   // human-readable classification reason
	Shape string    `json:"shape"` // observed value shape (numeric, uuid, path, ...)
	Prior float64   `json:"prior"` // classification certainty 0..1
}

// TechEntry is one detected technology with the evidence behind it.
type TechEntry struct {
	Kind     string   `json:"kind"` // server | cms | framework | lang | js-lib | waf
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	Evidence string   `json:"evidence"` // how it was detected
	Sources  []string `json:"sources"`  // which modules reported it
}

// AuthModel is what the scanner learned about authentication.
type AuthModel struct {
	HasLogin         bool     `json:"has_login"` // a login form/page was seen
	LoginURL         string   `json:"login_url,omitempty"`
	RegistrationOpen bool     `json:"registration_open"`
	CookieNames      []string `json:"cookie_names"` // session-ish cookies observed
	LoggedIn         bool     `json:"logged_in"`    // configured credentials worked
	AuthTested       bool     `json:"auth_tested"`  // we actually verified logged_in
	Notes            string   `json:"notes,omitempty"`
}

// NoiseProfile captures how noisy/fragile the target is. Thresholds all
// over the detection pipeline calibrate from this instead of using fixed
// constants.
type NoiseProfile struct {
	// Timing
	TimingP50    float64 `json:"timing_p50"` // seconds
	TimingP95    float64 `json:"timing_p95"`
	TimingJitter float64 `json:"timing_jitter"` // p95 - p50

	// Body noise: how much a page changes between two identical fetches
	// (dynamic tokens, timestamps, ads) after normalization, 0..1.
	BodyVariance  float64  `json:"body_variance"`
	DynamicTokens []string `json:"dynamic_tokens,omitempty"` // values that changed between fetches

	// Soft-404 behavior: what the server answers for paths that do not
	// exist under a known directory.
	Soft404Status int     `json:"soft404_status"`
	Soft404Sim    float64 `json:"soft404_sim"` // similarity of soft-404 to real pages

	// WAF
	WAFName   string `json:"waf_name,omitempty"`
	WAFBlocks bool   `json:"waf_blocks"`

	// Fragility: did the server refuse connections during profiling
	// (observed on load-fragile school servers)?
	ConnectionDrops int `json:"connection_drops"`

	Samples int `json:"samples"` // how many requests profiling used
}

// PlaybookCheck is one product-specific probe the brain derived from the
// detected stack (e.g. WordPress detected → wp-json user enumeration).
type PlaybookCheck struct {
	Path     string   `json:"path"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Why      string   `json:"why"`
	Evidence []string `json:"evidence,omitempty"` // substrings proving the check hit
}

// FilterProfile records how a target's server treats special characters
// in one parameter: which survived raw, which were stripped, and how the
// rest were encoded. The adaptive engine reads this to construct the NEXT
// payload instead of sending a fixed list - a pentester's "notice → adapt"
// loop.
type FilterProfile struct {
	Key      string            `json:"key"`                 // url|param
	Survived string            `json:"survived"`            // chars reflected raw
	Stripped string            `json:"stripped"`            // chars absent after reflection
	Encoded  map[string]string `json:"encoded,omitempty"`   // char → encoding seen ("'" → "&#39;")
	MathEval string            `json:"math_eval,omitempty"` // template engine detected ("jinja2")
	Notes    []string          `json:"notes,omitempty"`
}

// IntelEntry is one piece of intelligence extracted from the target's
// JavaScript: hidden endpoints, parameters, DOM sinks, config secrets or
// exposed source maps - each with the file and code context it came from.
type IntelEntry struct {
	Kind    string   `json:"kind"`              // endpoint | param | sink | secret | sourcemap
	Value   string   `json:"value"`             // endpoint URL / param name / sink expression
	File    string   `json:"file,omitempty"`    // JS file it was extracted from
	Context string   `json:"context,omitempty"` // surrounding code snippet
	Feeds   []string `json:"feeds,omitempty"`   // modules/parts of the engine it targets
}

// TargetModel is the full per-scan mental map.
type TargetModel struct {
	Target string `json:"target"`

	// AssetContext is the workspace's asset-value description ("fintech
	// LMS holding 40,000 student PII records", Session 3a/3b). The
	// impact-economics layer phrases chain narratives and report impact
	// against what the target actually holds.
	AssetContext string `json:"asset_context,omitempty"`

	Tech     []TechEntry     `json:"tech,omitempty"`
	Params   []ParamSem      `json:"params,omitempty"`
	Auth     AuthModel       `json:"auth"`
	Noise    NoiseProfile    `json:"noise"`
	Playbook []string        `json:"playbook,omitempty"` // human-readable playbook summary
	Checks   []PlaybookCheck `json:"playbook_checks,omitempty"`
	Filters  []FilterProfile `json:"filters,omitempty"`
	Intel    []IntelEntry    `json:"intel,omitempty"`

	mu sync.Mutex `json:"-"` // guards mutation during the scan
}

// AddPlaybook appends product-specific checks derived from the stack.
func (t *TargetModel) AddPlaybook(checks []PlaybookCheck) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Checks = append(t.Checks, checks...)
}

// AddIntel records one extracted-intelligence entry (deduped by kind+value).
func (t *TargetModel) AddIntel(e IntelEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Intel {
		if t.Intel[i].Kind == e.Kind && t.Intel[i].Value == e.Value {
			if e.File != "" {
				t.Intel[i].File = e.File
			}
			if e.Context != "" {
				t.Intel[i].Context = e.Context
			}
			return
		}
	}
	t.Intel = append(t.Intel, e)
}

// SetFilter records/merges one parameter's filter profile (strongest
// observation wins: more survived chars = richer profile).
func (t *TargetModel) SetFilter(fp FilterProfile) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Filters {
		if t.Filters[i].Key == fp.Key {
			if len(fp.Survived) >= len(t.Filters[i].Survived) {
				t.Filters[i] = fp
			}
			return
		}
	}
	t.Filters = append(t.Filters, fp)
}

// FilterFor returns a COPY of the observed filter profile for url|param
// (a copy, not a pointer: the model mutex must not be escaped while
// SetFilter may concurrently reallocate the slice). nil when unknown.
func (t *TargetModel) FilterFor(key string) *FilterProfile {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Filters {
		if t.Filters[i].Key == key {
			cp := t.Filters[i]
			return &cp
		}
	}
	return nil
}

// AddTech records a technology detection, merging duplicates.
func (t *TargetModel) AddTech(e TechEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Tech {
		if t.Tech[i].Kind == e.Kind && t.Tech[i].Name == e.Name {
			if e.Version != "" {
				t.Tech[i].Version = e.Version
			}
			t.Tech[i].Sources = mergeStrings(t.Tech[i].Sources, e.Sources...)
			return
		}
	}
	t.Tech = append(t.Tech, e)
}

// SetParam classifies one parameter (idempotent per URL+name+location).
func (t *TargetModel) SetParam(p ParamSem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Params {
		if t.Params[i].URL == p.URL && t.Params[i].Name == p.Name && t.Params[i].In == p.In {
			if p.Prior >= t.Params[i].Prior { // keep the strongest classification
				t.Params[i] = p
			}
			return
		}
	}
	t.Params = append(t.Params, p)
}

// RoleFor returns the inferred role of a parameter, or RoleFreeText.
func (t *TargetModel) RoleFor(url, name string) ParamRole {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.Params {
		if t.Params[i].Name == name && (url == "" || t.Params[i].URL == url) {
			return t.Params[i].Role
		}
	}
	return RoleFreeText
}

// HasCookie reports whether a cookie name was observed.
func (a *AuthModel) HasCookie(name string) bool {
	for _, c := range a.CookieNames {
		if c == name {
			return true
		}
	}
	return false
}

func mergeStrings(dst []string, add ...string) []string {
	for _, a := range add {
		found := false
		for _, d := range dst {
			if d == a {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, a)
		}
	}
	return dst
}

// ---- ScanShared wiring ----

// SetBrain attaches the scan's target model (built by the profiler).
func (s *ScanShared) SetBrain(t *TargetModel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.brain = t
}

// Brain returns the scan's target model, or nil when profiling has not
// run (tests, passive-only scans).
func (s *ScanShared) Brain() *TargetModel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.brain
}
