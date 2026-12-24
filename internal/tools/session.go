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
	"strings"
)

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
