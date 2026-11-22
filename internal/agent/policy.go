package agent

// Dispatch policy (phase 6a). The model proposes; this file refuses. These
// are code-level invariants, not prompt suggestions.

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Probe limits. Tier 1 (6a) is GET-only: exploration without side effects.
const (
	probeMaxHeaders  = 8
	probeMaxName     = 60
	probeMaxValue    = 300
	probeMaxURL      = 2048
	probeMaxWhy      = 300
	probeMaxSnippet  = 400
	probeMaxSnippetM = 600 // what the model sees of a response
)

// ErrOutOfScope / ErrInvalidProbe are sentinels so callers can map refusals
// to a 400 instead of a transport failure.
var (
	ErrOutOfScope   = fmt.Errorf("agent: probe URL is outside the scan's target host")
	ErrInvalidProbe = fmt.Errorf("agent: invalid probe")
)

// probeSpec is one validated probe. 6a: method is always GET.
type probeSpec struct {
	URL     string
	Why     string
	Expect  string
	Headers [][2]string
}

// headerMap flattens the headers for httpclient.Do.
func (p *probeSpec) headerMap() map[string]string {
	m := make(map[string]string, len(p.Headers))
	for _, h := range p.Headers {
		m[h[0]] = h[1]
	}
	return m
}

// dispatchChecks enforces every hard rule. Anything that fails here is
// logged as a refusal and counted; three in a row stop the loop.
func (a *Agent) dispatchChecks(spec *probeSpec) error {
	if len(spec.URL) > probeMaxURL {
		return fmt.Errorf("%w: url longer than %d bytes", ErrInvalidProbe, probeMaxURL)
	}
	u, err := url.Parse(spec.URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%w: %q is not an absolute URL", ErrInvalidProbe, spec.URL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidProbe)
	}
	if strings.ContainsAny(spec.URL, " \t\r\n\x00") {
		return fmt.Errorf("%w: url contains whitespace or control characters", ErrInvalidProbe)
	}
	// THE invariant: a probe may never leave the scan's target host. This is
	// checked here in code on every single request — not trusted to the prompt.
	if !a.scope.InScope(spec.URL) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, spec.URL)
	}
	for _, h := range spec.Headers {
		if strings.ContainsAny(h[0], "\r\n\x00") || strings.ContainsAny(h[1], "\r\n\x00") {
			return fmt.Errorf("%w: header %q contains a newline or NUL", ErrInvalidProbe, h[0])
		}
	}
	if strings.TrimSpace(spec.Why) == "" {
		return fmt.Errorf("%w: every probe needs a stated why", ErrInvalidProbe)
	}
	return nil
}

// validateProbe normalizes a raw model reply into a probeSpec. 6a: the
// method is forced to GET regardless of what the model asked for.
func validateProbe(raw *rawProbe, scope *core.Scope) (*probeSpec, error) {
	spec := &probeSpec{
		URL:    strings.TrimSpace(raw.URL),
		Why:    truncate(strings.TrimSpace(raw.Why), probeMaxWhy),
		Expect: truncate(strings.TrimSpace(raw.Expect), probeMaxWhy),
	}
	if spec.Why == "" {
		return nil, fmt.Errorf("%w: why is required", ErrInvalidProbe)
	}
	for i, h := range raw.Headers {
		if i >= probeMaxHeaders {
			break
		}
		name := strings.TrimSpace(h.Name)
		value := strings.TrimSpace(h.Value)
		if name == "" {
			continue
		}
		if strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%w: header %q contains a newline or NUL", ErrInvalidProbe, name)
		}
		if len(name) > probeMaxName {
			name = name[:probeMaxName]
		}
		if len(value) > probeMaxValue {
			value = value[:probeMaxValue]
		}
		spec.Headers = append(spec.Headers, [2]string{name, value})
	}
	if err := scopeChecks(spec, scope); err != nil {
		return nil, err
	}
	return spec, nil
}

// scopeChecks is the shared scope/URL validation (used by validateProbe and
// kept separate so tests can exercise it directly).
func scopeChecks(spec *probeSpec, scope *core.Scope) error {
	u, err := url.Parse(spec.URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%w: %q is not an absolute URL", ErrInvalidProbe, spec.URL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidProbe)
	}
	if !scope.InScope(spec.URL) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, spec.URL)
	}
	return nil
}

var _ = core.Scope{} // scope type used above; keeps the import honest in tests
