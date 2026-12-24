package core

// Mode controls which module groups a scan runs.
type Mode string

const (
	ModePassive    Mode = "passive"
	ModeSafe       Mode = "safe"
	ModeActive     Mode = "active"
	ModeAggressive Mode = "aggressive"
	ModeRoast      Mode = "roast" // recon + aggressive
)

// ScanSettings carries every tunable for a scan. One struct, one place -
// the v1 codebase duplicated ~40 CLI flags across three commands; that
// duplication is what this replaces.
type ScanSettings struct {
	// Target & mode. Mission (Session 7) is the UI-facing choice; when
	// set, Mode is RESOLVED from it (ApplyMission) and both are stored.
	Target  string  `json:"target"`
	Mode    Mode    `json:"mode"`
	Mission Mission `json:"mission,omitempty"`

	// Scope confinement (opt-in): when false (the default) the host
	// allowlist is inert - probes, redirects, crawls and agent requests
	// may reach any host the target's pages lead to, and the operator
	// owns the target list. true restores confinement to the declared
	// target (+subdomains), the behavior earlier audits called for.
	// ScopeAllow/Deny are workspace patterns (C9) - when present they
	// replace the seed-host allowlist; deny wins over allow.
	EnforceScope    bool     `json:"enforce_scope"`
	ScopeAllow      []string `json:"scope_allow,omitempty"`
	ScopeDeny       []string `json:"scope_deny,omitempty"`
	ScopeSubdomains bool     `json:"scope_subdomains,omitempty"`

	// Request budget
	Rate        float64 `json:"rate"`         // requests per second
	Concurrency int     `json:"concurrency"`  // per-module goroutine limit
	Timeout     float64 `json:"timeout"`      // per-request seconds
	MaxRequests int     `json:"max_requests"` // hard budget across the scan
	MaxPages    int     `json:"max_pages"`    // crawler page cap

	// Network
	Proxy     string   `json:"proxy,omitempty"`
	ProxyPool []string `json:"proxy_pool,omitempty"` // per-request proxy rotation
	DoH       string   `json:"doh,omitempty"`        // DNS-over-HTTPS resolver URL (JSON API)

	// HTTP client
	UserAgent    string  `json:"user_agent,omitempty"`
	RotateUA     bool    `json:"rotate_ua"`
	Jitter       float64 `json:"jitter"` // random delay 0..jitter seconds after each request
	MaxRedirects int     `json:"max_redirects"`

	// Stealth extras (Stage: client plumbing)
	RandomizeHeaders bool `json:"randomize_headers"` // browser-realistic noise headers
	RotateReferer    bool `json:"rotate_referer"`    // search-engine Referer rotation
	HumanTiming      bool `json:"human_timing"`      // occasional 2-5s reading pauses
	ParamPollution   bool `json:"param_pollution"`   // HPP: duplicate params (benign + payload)
	NormalizePaths   bool `json:"normalize_paths"`   // vary path shapes per probe

	// Out-of-band callbacks (self-hosted listener)
	OOBDomain string `json:"oob_domain,omitempty"` // wildcard domain resolving to this machine
	OOBListen string `json:"oob_listen,omitempty"` // listener address (default 127.0.0.1:8943)

	// NoEgress (v4 G5, register H-48): transport-level hard switch - when
	// true, every egress-capable layer (LLM client, OOB listener dial-out,
	// notification webhooks, KEV feed fetch) refuses to dial. The scan
	// itself still talks to the target: this is about the machine's other
	// network activity, not the scan.
	NoEgress bool `json:"no_egress"`

	// Transport techniques (Stage: transport level)
	RotateProtocol bool `json:"rotate_protocol"` // alternate HTTP/1.1 and HTTP/2 per request
	Chunked        bool `json:"chunked"`         // chunked transfer encoding for request bodies
	PadRequests    bool `json:"pad_requests"`    // pad urlencoded bodies past WAF inspection
	TLSRotate      bool `json:"tls_rotate"`      // rotate TLS/JA3 fingerprints (utls, HTTP/1.1 only)

	// Stealth / WAF (Phase 2 wiring)
	WAFEvasion      bool   `json:"waf_evasion"`
	WAFAdapt        bool   `json:"waf_adapt"`
	PayloadEncoding string `json:"payload_encoding,omitempty"`
	CaptchaAction   string `json:"captcha_action,omitempty"` // skip | pause | abort
	AutoBackoff     bool   `json:"auto_backoff"`

	// Verification (Phase 1)
	VerifyRounds int `json:"verify_rounds"` // re-send count required for reproducibility

	// RecallMode ("paranoid" profile, v4 C): recall over precision.
	// Soft-404 candidates surface as filtered findings with their reason
	// instead of being dropped; every stage decline is still counted and
	// published. H-07's missing recall mode.
	RecallMode bool `json:"recall_mode"`

	// Authenticated testing: either a raw cookie (simplest, works when the
	// user copies their session) or login credentials (form login is
	// attempted once at scan start). Credentials stay local to this
	// machine's config/db and are never written into reports.
	// AuthCookieB (Session 5, multi-role A/B): an OPTIONAL second session
	// cookie for a different role - the auth_matrix module diffs access
	// between role A, role B and anonymous on privileged URLs.
	AuthEnabled bool   `json:"auth_enabled"`
	AuthCookie  string `json:"auth_cookie,omitempty"`   // raw Cookie header value
	AuthCookieB string `json:"auth_cookie_b,omitempty"` // second role's cookie (A/B testing)
	AuthBearer  string `json:"auth_bearer,omitempty"`   // Authorization: Bearer value
	// AuthHeaders are extra request headers for authenticated testing
	// (memory-only; never persisted or exported).
	AuthHeaders  map[string]string `json:"-"`
	AuthLoginURL string            `json:"auth_login_url,omitempty"` // form login page
	AuthUsername string            `json:"auth_username,omitempty"`
	AuthPassword string            `json:"auth_password,omitempty"`

	// Completion webhook: POSTs a summary (counts + risk) when the scan
	// finishes. Payload styles: generic (JSON), discord, slack.
	NotifyWebhook string `json:"notify_webhook,omitempty"`
	NotifyKind    string `json:"notify_kind,omitempty"`

	// Modules
	Modules []string `json:"modules,omitempty"` // empty = default set for Mode

	// Runner identifies which process started the scan ("web" or "cli").
	// Used at web-console startup to only fail scans that this server
	// started (CLI scans may legitimately still be running elsewhere).
	Runner string `json:"runner,omitempty"`

	// Workspace (Session 3a): scans belong to a hunter workspace. The
	// workspace's asset-value context rides along as AssetContext and
	// drives the impact-economics layer - chains and reports phrase
	// impact by what the target actually holds.
	WorkspaceID  string `json:"workspace_id,omitempty"`
	AssetContext string `json:"asset_context,omitempty"`

	// KEVFeed (opt-in, audit-grade enrichment): URL of a CISA Known
	// Exploited Vulnerabilities catalog JSON. Empty = disabled (the
	// scanner makes NO external calls by default). When set, CVE findings
	// are annotated with the catalog's facts (date added, ransomware use).
	KEVFeed string `json:"kev_feed,omitempty"`

	// Analyst → Pentester handoff (Session 7): a pentester run can be a
	// CHILD of a completed analyst scan. It inherits the parent's target
	// model (noise profile, filter profiles, parameter semantics - skips
	// re-profiling entirely, so probes start calibrated) and carries the
	// fingerprints of the findings it is sent to exploit. FocusRef pairs
	// each fingerprint with its title/asset so the run can publish a
	// handoff manifest without a findings-store read.
	ParentScanID  string     `json:"parent_scan_id,omitempty"`
	FocusFindings []FocusRef `json:"focus_findings,omitempty"`
}

// FocusRef is one parent finding a pentester child run is sent to exploit.
type FocusRef struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Asset       string `json:"asset"`
}

// DefaultSettings returns conservative, safe-by-default settings.
func DefaultSettings() ScanSettings {
	return ScanSettings{
		Mode:          ModeSafe,
		Rate:          2.0,
		Concurrency:   5,
		Timeout:       10.0,
		MaxRequests:   5000,
		MaxPages:      100,
		MaxRedirects:  5,
		CaptchaAction: "skip",
		VerifyRounds:  2,
	}
}

// ApplyWAFEvasionPreset turns on the full stealth bundle: --waf-evasion
// enables every client-side technique with sensible defaults.
func (s *ScanSettings) ApplyWAFEvasionPreset() {
	if s.Jitter < 0.3 {
		s.Jitter = 0.3
	}
	s.RotateUA = true
	s.RandomizeHeaders = true
	s.RotateReferer = true
	s.HumanTiming = true
	s.AutoBackoff = true
}

// Valid validates settings ranges.
func (s *ScanSettings) Valid() error {
	if s.Target == "" {
		return ErrNoTarget
	}
	if s.Rate <= 0 || s.Concurrency <= 0 || s.Timeout <= 0 {
		return ErrBadTuning
	}
	switch s.Mode {
	case ModePassive, ModeSafe, ModeActive, ModeAggressive, ModeRoast:
	default:
		return ErrBadMode
	}
	if s.Mission != "" {
		if _, ok := ParseMission(string(s.Mission)); !ok {
			return ErrBadMode // reuse: invalid enum
		}
	}
	switch s.CaptchaAction {
	case "", "skip", "pause", "abort":
	default:
		return ErrBadMode // reuse: invalid enum
	}
	if s.PayloadEncoding != "" && !ValidEncoding(s.PayloadEncoding) {
		return ErrBadMode
	}
	return nil
}
