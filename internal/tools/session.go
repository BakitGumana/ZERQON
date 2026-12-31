package tools

// Session credentials (roadmap: authed exploitation). The operator's own
// session for their own target, supplied per run, held in the Env (memory
// only) - never persisted, never exported, and never auto-injected into
// command-shaped argv (secrets must not ride the trace as argv; CLI-tool
// auth like sqlmap's --cookie stays the model's explicit, visible choice).
//
// Injection rule: session headers FILL IN but never OVERRIDE an explicit
// header the call already carries - that is what makes A/B role diffing
// work (the model sets Cookie explicitly and the session stays out of the
// way).

import (
	"context"
	"strings"
	"sync"
	"time"
)

// SessionReauther re-mints a run's session when its login expires mid-campaign.
// A worker's authenticated request that comes back 401/403 asks it for a fresh
// Cookie header, which later requests then carry. It is the synchronized owner
// of the evolving cookie: the shared SessionCreds is never mutated in place
// (several workers read it concurrently), so there is no data race. nil on the
// Env means no live re-login.
type SessionReauther struct {
	mu       sync.Mutex
	relogin  func(ctx context.Context, host string) (cookie string, err error)
	cookie   string               // authoritative current Cookie header
	last     map[string]time.Time // per-host cooldown, so parallel 401s do not stampede the login
	cooldown time.Duration
}

// NewSessionReauther owns the run's cookie (seeded from the initial session)
// and re-mints it through relogin. relogin returns "" to decline (no stored
// credential for the host). Returns nil when relogin is nil.
func NewSessionReauther(initialCookie string, relogin func(ctx context.Context, host string) (string, error)) *SessionReauther {
	if relogin == nil {
		return nil
	}
	return &SessionReauther{
		relogin:  relogin,
		cookie:   initialCookie,
		last:     map[string]time.Time{},
		cooldown: 30 * time.Second,
	}
}

// Cookie returns the current Cookie header (locked).
func (r *SessionReauther) Cookie() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cookie
}

// Reauth mints a fresh cookie for host and adopts it as the run's session.
// It single-flights per host with a cooldown: a second worker hitting the same
// expiry inside the window gets the already-refreshed cookie instead of
// triggering another browser login. ok is true when a fresh cookie is in hand
// (whether this call minted it or the cooldown short-circuited to a prior one).
func (r *SessionReauther) Reauth(ctx context.Context, host string) (cookie string, ok bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, seen := r.last[host]; seen && time.Since(t) < r.cooldown {
		return r.cookie, r.cookie != ""
	}
	r.last[host] = time.Now()
	fresh, err := r.relogin(ctx, host)
	if err != nil || strings.TrimSpace(fresh) == "" {
		return "", false
	}
	r.cookie = fresh
	return fresh, true
}

// SessionCreds is one run's authenticated view.
type SessionCreds struct {
	CookieA string            // raw Cookie header - primary role
	CookieB string            // raw Cookie header - second role (A/B diffing)
	Bearer  string            // Authorization: Bearer
	Headers map[string]string // extra headers (X-API-Key, …)
}

// Empty reports whether there is anything to inject.
func (s *SessionCreds) Empty() bool {
	return s == nil || (s.CookieA == "" && s.Bearer == "" && len(s.Headers) == 0)
}

// hasHeader reports whether headers already carry name (case-insensitive).
func hasHeader(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// Apply injects the session into a header map. Explicit headers win.
func (s *SessionCreds) Apply(headers map[string]string) {
	if s.Empty() || headers == nil {
		return
	}
	if !hasHeader(headers, "Cookie") && s.CookieA != "" {
		headers["Cookie"] = s.CookieA
	}
	if !hasHeader(headers, "Authorization") && s.Bearer != "" {
		headers["Authorization"] = "Bearer " + s.Bearer
	}
	for k, v := range s.Headers {
		if strings.TrimSpace(k) != "" && !hasHeader(headers, k) {
			headers[k] = v
		}
	}
}

// ParseCookieHeader splits a raw Cookie header into pairs for browser
// injection ("k=v; k2=v2" -> [["k","v"],["k2","v2"]]).
func ParseCookieHeader(raw string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.Index(part, "=")
		if i <= 0 {
			continue
		}
		out = append(out, [2]string{strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])})
	}
	return out
}
