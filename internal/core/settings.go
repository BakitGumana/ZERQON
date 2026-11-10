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

// ScanSettings carries every tunable for a scan. One struct, one place —
// the v1 codebase duplicated ~40 CLI flags across three commands; that
// duplication is what this replaces.
type ScanSettings struct {
	// Target & mode
	Target string `json:"target"`
	Mode   Mode   `json:"mode"`

	// Request budget
	Rate        float64 `json:"rate"`         // requests per second
	Concurrency int     `json:"concurrency"`  // per-module goroutine limit
	Timeout     float64 `json:"timeout"`      // per-request seconds
	MaxRequests int     `json:"max_requests"` // hard budget across the scan
	MaxPages    int     `json:"max_pages"`    // crawler page cap

	// Network
	Proxy string `json:"proxy,omitempty"`
	DoH   bool   `json:"doh"` // DNS-over-HTTPS resolution

	// HTTP client
	UserAgent    string  `json:"user_agent,omitempty"`
	RotateUA     bool    `json:"rotate_ua"`
	Jitter       float64 `json:"jitter"` // random delay 0..jitter seconds after each request
	MaxRedirects int     `json:"max_redirects"`

	// Stealth / WAF (Phase 2 wiring)
	WAFEvasion      bool   `json:"waf_evasion"`
	WAFAdapt        bool   `json:"waf_adapt"`
	PayloadEncoding string `json:"payload_encoding,omitempty"`
	CaptchaAction   string `json:"captcha_action,omitempty"` // skip | pause | abort
	AutoBackoff     bool   `json:"auto_backoff"`

	// Verification (Phase 1)
	VerifyRounds int `json:"verify_rounds"` // re-send count required for reproducibility

	// Modules
	Modules []string `json:"modules,omitempty"` // empty = default set for Mode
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
	return nil
}
