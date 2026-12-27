package core

// ObservationScope (Phase 3.1): the structured address of one
// observation - WHAT was tested, and, just as deliberately, what was NOT.
// A fact that carries a scope lets the engine find blind spots across
// facts (the untested dimensions nobody re-dispatched) and lets a newer
// conclusive observation on the same scope supersede an older one. The
// scope is a code-validated struct carried in the fact's body under the
// scopeFactKey - free text stays free text, structured observations opt
// in.

import "strings"

// ObservationScope names the dimensions of one observation.
type ObservationScope struct {
	Host   string `json:"host,omitempty"`   // target host or authority tested
	Path   string `json:"path,omitempty"`   // endpoint path or route tested
	Method string `json:"method,omitempty"` // HTTP method / protocol operation
	Actor  string `json:"actor,omitempty"`  // identity, role or auth state used
	// UntestedDimensions lists what was NOT tested under this observation
	// (other roles, the POST method, alternate encodings...). The blindspot
	// detector renders these as the campaign's observation gaps.
	UntestedDimensions []string `json:"untested_dimensions,omitempty"`
}

// ScopeFactKey is the body key a structured fact carries. The fact TITLE
// stays the human line; the scope rides as a one-line JSON block at the
// end of the body, written and read only by code.
const ScopeFactKey = "observation_scope"

// ScopeBounds keep a scope sane and cheap.
const (
	ScopeMaxDimensions = 8
	ScopeMaxFieldLen   = 96
)

// NormalizeScope validates and bounds a scope. A nil/empty scope is NOT an
// error - a plain fact simply has none. Errors are honest: a malformed
// scope (unknown junk, over-long fields) is refused rather than silently
// trimmed into a different observation.
func NormalizeScope(s *ObservationScope) (*ObservationScope, error) {
	if s == nil {
		return nil, nil
	}
	out := &ObservationScope{
		Host:   strings.TrimSpace(s.Host),
		Path:   strings.TrimSpace(s.Path),
		Method: strings.ToUpper(strings.TrimSpace(s.Method)),
		Actor:  strings.TrimSpace(s.Actor),
	}
	for _, f := range []struct{ name, v string }{
		{"host", out.Host}, {"path", out.Path}, {"method", out.Method}, {"actor", out.Actor},
	} {
		if len([]rune(f.v)) > ScopeMaxFieldLen {
			return nil, ErrScopeFieldTooLong{Field: f.name}
		}
	}
	seen := map[string]bool{}
	for _, d := range s.UntestedDimensions {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if len([]rune(d)) > ScopeMaxFieldLen {
			return nil, ErrScopeFieldTooLong{Field: "untested_dimensions"}
		}
		if len(out.UntestedDimensions) >= ScopeMaxDimensions {
			return nil, ErrScopeTooManyDimensions
		}
		if !seen[d] {
			seen[d] = true
			out.UntestedDimensions = append(out.UntestedDimensions, d)
		}
	}
	if out.Host == "" && out.Path == "" && out.Method == "" && len(out.UntestedDimensions) == 0 {
		return nil, nil // nothing structured: not a scope
	}
	return out, nil
}

// ErrScopeFieldTooLong reports an over-long scope field.
type ErrScopeFieldTooLong struct{ Field string }

func (e ErrScopeFieldTooLong) Error() string {
	return "observation scope field too long: " + e.Field
}

// ErrScopeTooManyDimensions reports an over-broad untested list.
var ErrScopeTooManyDimensions = errScope("observation scope: too many untested dimensions")

type errScope string

func (e errScope) Error() string { return string(e) }

// ScopeKey is the comparable identity of a scope: host, path, method and
// actor (case-normalized where HTTP says so). The second return is false
// when the scope is too indeterminate to supersede anything (no host and
// no path) - such scopes keep their per-fact identity instead of colliding.
func ScopeKey(s *ObservationScope) (string, bool) {
	if s == nil {
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(s.Host))
	path := strings.TrimSpace(s.Path)
	if host == "" && path == "" {
		return "", false
	}
	return strings.Join([]string{host, path, strings.ToUpper(strings.TrimSpace(s.Method)),
		strings.TrimSpace(s.Actor)}, "\x00"), true
}
