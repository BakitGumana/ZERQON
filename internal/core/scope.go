package core

import (
	"errors"
	"net/url"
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
type Scope struct {
	Hosts       map[string]struct{} // allowed hosts (normalized, no port, no scheme)
	MaxRequests int
	subdomains  bool // whether subdomains of the seed host are in scope
}

// NewScope builds a scope from a target URL/host.
// The seed host and (optionally) its subdomains are in scope.
func NewScope(target string, allowSubdomains bool) (*Scope, error) {
	host, err := NormalizeHost(target)
	if err != nil {
		return nil, err
	}
	s := &Scope{
		Hosts:      map[string]struct{}{host: {}},
		subdomains: allowSubdomains,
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

// InScope reports whether the given URL/host may be requested.
func (s *Scope) InScope(target string) bool {
	host, err := NormalizeHost(target)
	if err != nil {
		return false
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
