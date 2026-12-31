package policy

// ScopeGate (governance A1, OPT-IN): when the operator enables it for a
// task, a tool call that TARGETS a host outside the approved scope asks
// first - through the same approvals queue as any ask rule. Default OFF:
// the exploiter tier's no-host-restrictions posture is exactly what it was
// until the operator names a scope. The gate asks, it never silently
// allows, and with no approver wired it denies closed like every ask.

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// ScopeGate is the per-task target scope. Entries are hosts, "*.suffix"
// wildcards, bare IPs or CIDRs - the same forms the egress allowlist
// speaks, so an operator approval reads the same in both places.
type ScopeGate struct {
	mu      sync.Mutex
	enabled bool
	entries []string
	// sealed scopes come from a signed file: out-of-scope calls are refused
	// without asking, and nothing can be added.
	sealed bool
}

// NewScopeGate builds the gate. The target host is seeded by the caller
// (a campaign is always in scope for its own target).
func NewScopeGate(enabled bool, entries []string) *ScopeGate {
	return &ScopeGate{enabled: enabled, entries: append([]string(nil), entries...)}
}

// NewSealedScopeGate builds an enabled gate that nobody can widen or turn off.
func NewSealedScopeGate(entries []string) *ScopeGate {
	g := NewScopeGate(true, entries)
	g.sealed = true
	return g
}

// Sealed reports whether the scope is fixed for the whole campaign.
func (g *ScopeGate) Sealed() bool { return g != nil && g.sealed }

// Enable flips the gate at runtime.
func (g *ScopeGate) Enable(on bool) {
	g.mu.Lock()
	g.enabled = on || g.sealed
	g.mu.Unlock()
}

// Enabled reports the live state.
func (g *ScopeGate) Enabled() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.enabled
}

// Add appends one scope entry (the operator approving a host mid-run).
func (g *ScopeGate) Add(entry string) error {
	if g.Sealed() {
		return errors.New("scope: fixed by the signed scope file; sign a new one to change it")
	}
	entry = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(entry), ".")))
	if entry == "" {
		return errors.New("scope: empty entry")
	}
	if strings.Contains(entry, "/") {
		if _, _, err := net.ParseCIDR(entry); err != nil {
			return errors.New("scope: bad CIDR " + entry)
		}
	} else if ip := net.ParseIP(entry); ip == nil && !validHostEntry(entry) {
		return errors.New("scope: bad host entry " + entry)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, have := range g.entries {
		if strings.EqualFold(have, entry) {
			return nil
		}
	}
	g.entries = append(g.entries, entry)
	return nil
}

// Entries returns a copy of the scope.
func (g *ScopeGate) Entries() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.entries...)
}

func validHostEntry(entry string) bool {
	if strings.HasPrefix(entry, "*.") && len(entry) > 2 {
		entry = strings.TrimPrefix(entry, "*.")
	}
	return entry != "" && !strings.ContainsAny(entry, " \t/?#@") &&
		strings.Contains(entry, ".") || net.ParseIP(strings.TrimPrefix(entry, "*.")) != nil
}

// InScope reports whether one host is inside the scope.
func (g *ScopeGate) InScope(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, entry := range g.entries {
		entry = strings.ToLower(strings.TrimSpace(entry))
		switch {
		case strings.HasPrefix(entry, "*.") && len(entry) > 2:
			suffix := strings.TrimPrefix(entry, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		case strings.Contains(entry, "/"):
			if _, ipnet, err := net.ParseCIDR(entry); err == nil {
				if ip := net.ParseIP(host); ip != nil && ipnet.Contains(ip) {
					return true
				}
			}
		case net.ParseIP(entry) != nil && net.ParseIP(host) != nil:
			if net.ParseIP(entry).Equal(net.ParseIP(host)) {
				return true
			}
		default:
			if entry == host {
				return true
			}
		}
	}
	return false
}

// urlInText catches targets the model embeds inside shell strings -
// `bash -c "curl https://out-of-scope.tld"` never yields a clean argv
// token, and a scope gate that only read argv would be decorative.
var urlInText = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9._-]+|\[[0-9a-f:]+\])`)

// ScopeTargets extracts every host a call aims at: the URL field, every
// URL embedded in the rendered call, and a trailing bare-host argv token
// (the nmap shape). A call with no extractable target - file tools, graph
// tools - is always in scope: the gate judges NETWORK intent, and finding
// none means there is nothing to judge.
func ScopeTargets(call *Call) []string {
	if call == nil {
		return nil
	}
	var out []string
	add := func(h string) {
		if h == "" {
			return
		}
		h = strings.ToLower(strings.Trim(h, "[]"))
		for _, have := range out {
			if have == h {
				return
			}
		}
		out = append(out, h)
	}
	if call.URL != "" {
		if u, err := url.Parse(call.URL); err == nil {
			add(u.Hostname())
		}
	}
	rendered := call.Render()
	for _, m := range urlInText.FindAllStringSubmatch(rendered, -1) {
		add(m[1])
	}
	if len(call.Command) > 0 {
		for i := len(call.Command) - 1; i > 0; i-- {
			a := call.Command[i]
			if strings.HasPrefix(a, "-") || strings.Contains(a, "://") || strings.ContainsAny(a, " \t") {
				continue
			}
			if strings.Contains(a, ".") || net.ParseIP(strings.Trim(a, "[]")) != nil {
				add(a)
				break
			}
		}
	}
	return out
}

// OutOfScope returns the targets outside the gate's scope (empty = the
// call may run).
func (g *ScopeGate) OutOfScope(targets []string) []string {
	var out []string
	for _, t := range targets {
		if !g.InScope(t) {
			out = append(out, t)
		}
	}
	return out
}
