package core

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Sentinel errors used across the core packages.
var (
	ErrNoTarget   = errors.New("core: no target specified")
	ErrBadMode    = errors.New("core: invalid scan mode")
	ErrBadTuning  = errors.New("core: rate/concurrency/timeout must be positive")
	ErrOutOfScope = errors.New("core: request target out of scope")
)

// Scope is the request budget + host allowlist enforced on every probe.
// Modules must go through it; the engine enforces it in ModuleContext.
//
// Confinement is an explicit per-run choice, not an invariant: when a
// scope is built UNENFORCED, InScope allows every host and nothing
// refuses anything. The operator owns the target list.
type Scope struct {
	Hosts       map[string]struct{} // allowed hosts (normalized, no port, no scheme)
	MaxRequests int
	subdomains  bool           // whether subdomains of the seed host are in scope
	enforced    bool           // false = the allowlist is inert; every host is allowed
	patterns    []scopePattern // workspace allow/deny patterns (C9); nil = seed-host mode
	hasAllows   bool
	allowAll    bool // deny-only patterns: everything is allowed minus denies
}

// Enforced reports whether this scope actually confines (opt-in runs only).
func (s *Scope) Enforced() bool { return s != nil && s.enforced }

// NewScope builds a scope from a target URL/host.
// The seed host and (optionally) its subdomains are in scope. When enforce
// is false the allowlist is inert: probes, redirects and crawls may reach
// any host the target's pages lead to. Pass true (settings.EnforceScope /
// --enforce-scope) to restore confinement to the declared target.
func NewScope(target string, allowSubdomains bool, enforce bool) (*Scope, error) {
	host, err := NormalizeHost(target)
	if err != nil {
		return nil, err
	}
	s := &Scope{
		Hosts:      map[string]struct{}{host: {}},
		subdomains: allowSubdomains,
		enforced:   enforce,
	}
	return s, nil
}

// NormalizeHost extracts and lowercases the hostname from a URL or bare host.
func NormalizeHost(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", ErrNoTarget
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" {
		return "", ErrNoTarget
	}
	return strings.ToLower(u.Hostname()), nil
}

// scopePattern is one workspace allow/deny entry (C9): host glob with an
// optional path glob, or a path-only deny ("any host under this path").
type scopePattern struct {
	host string // lowercase; "" = any host (deny lists only)
	path string // "" = any path; glob, `*` crosses `/`
	deny bool
	re   *regexp.Regexp // compiled path glob (nil when no path)
}

// NewScopeFromPatterns builds a scope from explicit allow/deny patterns
// (workspace scope definition, C9). Allow entries name hosts (with an
// optional path glob): "acme.com", "*.acme.com", "acme.com/api/*". Deny
// entries may be host+path or path-only ("/logout", "/delete/*").
// Deny wins over allow. With no allow entries, every host is allowed
// minus denies. enforce=false keeps everything inert, as everywhere.
func NewScopeFromPatterns(allows, denies []string, subdomains bool, enforce bool) (*Scope, error) {
	s := &Scope{
		Hosts:      map[string]struct{}{},
		subdomains: subdomains,
		enforced:   enforce,
	}
	for _, a := range allows {
		p, ok := parsePattern(a, false)
		if !ok {
			continue
		}
		if p.host != "" {
			s.Hosts[p.host] = struct{}{}
		}
		s.hasAllows = true
		s.patterns = append(s.patterns, p)
	}
	for _, d := range denies {
		if p, ok := parsePattern(d, true); ok {
			s.patterns = append(s.patterns, p)
		}
	}
	// deny-only scopes allow every host minus the denies (the operator
	// said "everything except"); the seed-host allowlist does not apply
	s.allowAll = !s.hasAllows && len(s.patterns) > 0
	return s, nil
}

// parsePattern splits one entry into host + path glob and compiles the
// path matcher. Entries are "host", "host/path", "/path" (deny-only).
func parsePattern(entry string, deny bool) (scopePattern, bool) {
	e := strings.TrimSpace(strings.ToLower(entry))
	if e == "" {
		return scopePattern{}, false
	}
	p := scopePattern{deny: deny}
	if i := strings.Index(e, "/"); i >= 0 {
		p.host = strings.TrimSpace(e[:i])
		p.path = e[i:] // keeps the leading slash
	} else {
		p.host = e
	}
	if p.path != "" {
		re, err := regexp.Compile(globToRegex(p.path))
		if err != nil {
			return scopePattern{}, false
		}
		p.re = re
	}
	if p.host != "" && !strings.Contains(p.host, "*") {
		if _, err := NormalizeHost(p.host); err != nil {
			return scopePattern{}, false
		}
	}
	return p, true
}

// globToRegex converts a simple glob (`*` crosses `/`, `?` is one char)
// into an anchored regular expression.
func globToRegex(g string) string {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range g {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return b.String()
}

// hostMatches reports whether a host satisfies one entry's host part:
// exact match, `*.domain` glob (which also covers the bare domain), or
// the scope's subdomains toggle for plain entries.
func (s *Scope) hostMatches(patternHost, host string) bool {
	if patternHost == "" {
		return true
	}
	if strings.HasPrefix(patternHost, "*.") {
		base := strings.TrimPrefix(patternHost, "*.")
		return host == base || strings.HasSuffix(host, "."+base)
	}
	if host == patternHost {
		return true
	}
	return s.subdomains && strings.HasSuffix(host, "."+patternHost)
}

// patternMatches applies one entry to a host/path pair.
func (s *Scope) patternMatches(p scopePattern, host, path string) bool {
	if p.host != "" && !s.hostMatches(p.host, host) {
		return false
	}
	if p.re == nil {
		return true
	}
	if path == "" {
		path = "/"
	}
	return p.re.MatchString(path)
}

// InScope reports whether the given URL/host may be requested. An
// unenforced scope allows every host - confinement is opt-in. With
// workspace patterns (C9): deny entries win, then allow entries; with no
// allow entries the seed-host allowlist decides as before.
func (s *Scope) InScope(target string) bool {
	if !s.enforced {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	path := u.Path
	if path == "" {
		path = "/"
	}
	if len(s.patterns) > 0 {
		for _, p := range s.patterns {
			if p.deny && s.patternMatches(p, host, path) {
				return false
			}
		}
		if s.hasAllows {
			for _, p := range s.patterns {
				if !p.deny && s.patternMatches(p, host, path) {
					return true
				}
			}
			return false
		}
		if s.allowAll {
			return true // deny-only: everything else is fair game
		}
		// unreachable: patterns imply hasAllows or allowAll
	}
	if _, ok := s.Hosts[host]; ok {
		return true
	}
	if s.subdomains {
		for h := range s.Hosts {
			if strings.HasSuffix(host, "."+h) {
				return true
			}
		}
	}
	return false
}

// AddHost expands the allowlist (e.g. for verified redirects within the target).
func (s *Scope) AddHost(host string) error {
	h, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	s.Hosts[h] = struct{}{}
	return nil
}
