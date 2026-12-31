package scopefile

// Signed scope (P5): the operator's engagement scope as a reviewable,
// signable, ENFORCED artifact - hosts, deny patterns, allowed methods, a
// rate ceiling and a time window - committed to the engagement repo,
// verified before a campaign starts, and consumed as the egress allowlist
// seed. Env-var scope is fine for a demo; a signed, reviewable artifact is
// what lets you point the tool at a real client on a Friday afternoon.
//
// Trust model: the signature is HMAC-SHA256 over the canonical scope body,
// keyed from the operator's local key material. A scope file without a
// signature is LOADABLE only in verify-fail mode: the CLI reports it as
// unsigned, and a campaign that requires a signed scope refuses it.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
	_ "time/tzdata" // Windows has no system zone database
)

// Version is the scope-file format version.
const Version = 1

// Window is the allowed execution window (business hours, an emergency
// maintenance slot): days in the operator's locale (Mon..Sun), start/end
// "HH:MM" in the file's timezone.
type Window struct {
	Days  []string `json:"days"`         // "Mon", "Tue", ... empty = every day
	Start string   `json:"start"`        // "09:00"
	End   string   `json:"end"`          // "18:00"
	TZ    string   `json:"tz,omitempty"` // IANA name; empty = local
}

// ScopeFile is the signed engagement scope.
type ScopeFile struct {
	Version   int      `json:"version"`
	Target    string   `json:"target"`                    // the campaign target (host or URL)
	Hosts     []string `json:"hosts,omitempty"`           // extra in-scope hosts (exact or *.suffix wildcards)
	DenyRe    []string `json:"deny_patterns,omitempty"`   // regex: paths/urls never touched
	Methods   []string `json:"allowed_methods,omitempty"` // empty = all standard
	RateRPM   int      `json:"rate_rpm,omitempty"`        // request ceiling per minute; 0 = engine default
	Window    *Window  `json:"window,omitempty"`          // when the campaign may run; nil = anytime
	Notes     string   `json:"notes,omitempty"`
	Signature string   `json:"signature,omitempty"`
}

// canonicalBody is what the signature covers.
func (s ScopeFile) canonicalBody() string {
	b, _ := json.Marshal(struct {
		Version int      `json:"version"`
		Target  string   `json:"target"`
		Hosts   []string `json:"hosts,omitempty"`
		DenyRe  []string `json:"deny_patterns,omitempty"`
		Methods []string `json:"allowed_methods,omitempty"`
		RateRPM int      `json:"rate_rpm,omitempty"`
		Window  *Window  `json:"window,omitempty"`
		Notes   string   `json:"notes,omitempty"`
	}{s.Version, s.Target, s.Hosts, s.DenyRe, s.Methods, s.RateRPM, s.Window, s.Notes})
	return string(b)
}

// Sign seals the scope with HMAC-SHA256 keyed from the operator's key.
func (s *ScopeFile) Sign(key []byte) {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(s.canonicalBody()))
	s.Signature = hex.EncodeToString(mac.Sum(nil))
}

// Verify reports whether the signature is intact. An unsigned scope
// verifies false - the caller decides whether that refuses the run.
func (s ScopeFile) Verify(key []byte) bool {
	if s.Signature == "" {
		return false
	}
	sig, err := hex.DecodeString(s.Signature)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(s.canonicalBody()))
	return hmac.Equal(sig, mac.Sum(nil))
}

// Save writes the scope file (signed or unsigned).
func (s ScopeFile) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Load reads a scope file. It does NOT verify - callers check Verify()
// against the engagement key and refuse unsigned files where required.
func Load(path string) (*ScopeFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scopefile: %w", err)
	}
	return Parse(b)
}

// Parse is Load for content already in memory.
func Parse(b []byte) (*ScopeFile, error) {
	var s ScopeFile
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("scopefile: parse: %w", err)
	}
	if s.Version != Version {
		return nil, fmt.Errorf("scopefile: version %d unsupported (want %d)", s.Version, Version)
	}
	if strings.TrimSpace(s.Target) == "" {
		return nil, fmt.Errorf("scopefile: no target")
	}
	if err := s.Window.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate refuses a window that could not be evaluated. Times must be
// zero-padded HH:MM: they are compared as text.
func (w *Window) Validate() error {
	if w == nil {
		return nil
	}
	for _, d := range w.Days {
		if _, err := time.Parse("Mon", strings.TrimSpace(d)); err != nil {
			return fmt.Errorf("scopefile: window day %q (want Mon..Sun)", d)
		}
	}
	if (w.Start == "") != (w.End == "") {
		return fmt.Errorf("scopefile: window needs both start and end, or neither")
	}
	for _, clock := range []string{w.Start, w.End} {
		if clock == "" {
			continue
		}
		if t, err := time.Parse("15:04", clock); err != nil || t.Format("15:04") != clock {
			return fmt.Errorf("scopefile: window time %q (want HH:MM)", clock)
		}
	}
	if _, err := w.location(); err != nil {
		return fmt.Errorf("scopefile: window tz %q: %w", w.TZ, err)
	}
	return nil
}

func (w *Window) location() (*time.Location, error) {
	if w.TZ == "" {
		return nil, nil // keep the caller's zone
	}
	return time.LoadLocation(w.TZ)
}

func (w *Window) onDay(t time.Time) bool {
	if len(w.Days) == 0 {
		return true
	}
	for _, d := range w.Days {
		if strings.EqualFold(strings.TrimSpace(d), t.Format("Mon")) {
			return true
		}
	}
	return false
}

// contains evaluates t in the zone it already carries. A window whose end is
// before its start runs past midnight and belongs to the day it started.
func (w *Window) contains(t time.Time) bool {
	if w.Start == "" && w.End == "" {
		return w.onDay(t)
	}
	clock := t.Format("15:04")
	if w.Start <= w.End {
		return w.onDay(t) && clock >= w.Start && clock <= w.End
	}
	return w.onDay(t) && clock >= w.Start || w.onDay(t.AddDate(0, 0, -1)) && clock <= w.End
}

// Contains reports whether t is inside the window. Nil is always open; a
// window that does not validate is always closed.
func (w *Window) Contains(t time.Time) bool { return w.Until(t) == 0 }

// Until returns how long until the window is open: 0 when it is open now.
// It is never 0 for a closed window; one that does not open within 8 days
// (or does not validate) reports a day, so callers keep waiting.
func (w *Window) Until(t time.Time) time.Duration {
	if w == nil {
		return 0
	}
	if w.Validate() != nil {
		return 24 * time.Hour
	}
	if loc, _ := w.location(); loc != nil {
		t = t.In(loc)
	}
	if w.contains(t) {
		return 0
	}
	minute := t.Truncate(time.Minute)
	for i := 1; i <= 8*24*60; i++ {
		if next := minute.Add(time.Duration(i) * time.Minute); w.contains(next) {
			return next.Sub(t)
		}
	}
	return 24 * time.Hour
}

// InWindow reports whether t falls inside the scope's execution window.
// A scope without a window is always in-window. Outside the window the
// campaign WAITS (the time-box), it does not fail - the point is
// business-hours-only, not a refusal.
func (s *ScopeFile) InWindow(t time.Time) bool { return s.Window.Contains(t) }

// Unenforced names the constraints in this scope that no campaign gate
// applies. A run must refuse them rather than ignore a signed limit.
func (s *ScopeFile) Unenforced() []string {
	var out []string
	if len(s.DenyRe) > 0 {
		out = append(out, "deny_patterns")
	}
	if len(s.Methods) > 0 {
		out = append(out, "allowed_methods")
	}
	if s.RateRPM != 0 {
		out = append(out, "rate_rpm")
	}
	return out
}

// Covers reports whether a campaign target's host is named by the scope.
func (s *ScopeFile) Covers(target string) bool {
	host := hostname(target)
	if host == "" {
		return false
	}
	for _, entry := range s.AllowlistSeed() {
		if entry == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(entry, "*."); ok && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// AllowlistSeed returns the egress allowlist entries the scope seeds: the
// target plus every named host. Derived hosts (redirects, discovered
// assets) are NOT here by design - the scope names what is in scope.
func (s *ScopeFile) AllowlistSeed() []string {
	seed := []string{hostname(s.Target)}
	for _, h := range s.Hosts {
		host := hostname(h)
		if host != "" && !strings.EqualFold(host, seed[0]) {
			seed = append(seed, host)
		}
	}
	return seed
}

// hostname reduces a target or host entry to the bare form the egress
// allowlist speaks: no scheme, credentials, path or port. CIDRs and
// "*.suffix" wildcards are kept.
func hostname(entry string) string {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if _, _, err := net.ParseCIDR(entry); err == nil {
		return entry
	}
	if i := strings.Index(entry, "://"); i >= 0 {
		entry = entry[i+3:]
	}
	if i := strings.IndexAny(entry, "/?#"); i >= 0 {
		entry = entry[:i]
	}
	if i := strings.LastIndex(entry, "@"); i >= 0 {
		entry = entry[i+1:]
	}
	if net.ParseIP(entry) == nil {
		if h, _, err := net.SplitHostPort(entry); err == nil {
			entry = h
		}
	}
	return strings.TrimSuffix(strings.Trim(entry, "[]"), ".")
}
