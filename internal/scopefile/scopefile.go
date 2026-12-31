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
	"os"
	"strings"
	"time"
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
	var s ScopeFile
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("scopefile: parse %s: %w", path, err)
	}
	if s.Version != Version {
		return nil, fmt.Errorf("scopefile: version %d unsupported (want %d)", s.Version, Version)
	}
	if strings.TrimSpace(s.Target) == "" {
		return nil, fmt.Errorf("scopefile: no target")
	}
	return &s, nil
}

// InWindow reports whether t falls inside the scope's execution window.
// A scope without a window is always in-window. Outside the window the
// campaign WAITS (the time-box), it does not fail - the point is
// business-hours-only, not a refusal.
func (s *ScopeFile) InWindow(t time.Time) bool {
	if s.Window == nil {
		return true
	}
	w := s.Window
	if len(w.Days) > 0 {
		day := t.Format("Mon")
		ok := false
		for _, d := range w.Days {
			if strings.EqualFold(strings.TrimSpace(d), day) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if w.Start == "" || w.End == "" {
		return true
	}
	clock := t.Format("15:04")
	return clock >= w.Start && clock <= w.End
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

func hostname(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	if i := strings.Index(entry, "://"); i >= 0 {
		entry = entry[i+3:]
	}
	if i := strings.IndexAny(entry, "/?#"); i >= 0 {
		entry = entry[:i]
	}
	return strings.ToLower(strings.TrimSuffix(entry, "."))
}
