package agent

// Dispatch policy (phase 6a). The model proposes; this file refuses. These
// are code-level invariants, not prompt suggestions.

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Probe limits. Tier 1 (6a) is GET-only: exploration without side effects.
// Tier 2 (6b) adds state-changing methods behind typed confirmation and,
// optionally, per-step approval.
const (
	probeMaxHeaders  = 8
	probeMaxName     = 60
	probeMaxValue    = 300
	probeMaxURL      = 2048
	probeMaxWhy      = 300
	probeMaxSnippet  = 400
	probeMaxSnippetM = 600 // what the model sees of a response
	probeMaxBody     = 4096
)

// writeMethods are the state-changing methods tier 2 may use - never in
// tier 1, and only after the operator typed the confirmation phrase.
var writeMethods = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// ErrOutOfScope / ErrInvalidProbe are sentinels so callers can map refusals
// to a 400 instead of a transport failure.
var (
	ErrOutOfScope   = fmt.Errorf("agent: probe URL is outside the scan's target host")
	ErrInvalidProbe = fmt.Errorf("agent: invalid probe")
)

// PendingProbe is a write probe awaiting operator approval (tier 2,
// approve-each mode). It is a snapshot: the dispatcher has NOT sent it.
type PendingProbe struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Why    string `json:"why"`
	Expect string `json:"expect,omitempty"`
	Body   string `json:"body,omitempty"`
}

// probeSpec is one validated probe. Tier 1: Method is always GET. Tier 2:
// the model may propose a write method (validated against AllowWrites).
// depth is the frontier depth the candidate came from (0 = free proposal).
type probeSpec struct {
	Method  string
	URL     string
	Why     string
	Expect  string
	Headers [][2]string
	Body    string
	depth   int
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
	// Host confinement: enforced only when the run's scope was built
	// enforced (settings.EnforceScope / --enforce-scope). By default the
	// scope is unenforced and every host is allowed - the operator owns
	// the target list.
	if !a.scope.InScope(spec.URL) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, spec.URL)
	}
	// method rules: tier 1 is GET-only; tier 2 requires the run to have
	// been started with AllowWrites (a plain capability switch)
	if writeMethods[spec.Method] && !a.AllowWrites {
		return fmt.Errorf("%w: method %s requires a write-enabled run (typed confirmation)", ErrInvalidProbe, spec.Method)
	}
	if len(spec.Body) > probeMaxBody {
		return fmt.Errorf("%w: body longer than %d bytes", ErrInvalidProbe, probeMaxBody)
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

// validateProbe normalizes a raw model reply into a probeSpec. Tier 1
// (allowWrites=false): any non-GET method is downgraded to GET. Tier 2:
// the proposed method is kept when whitelisted.
func validateProbe(raw *rawProbe, scope *core.Scope, allowWrites bool) (*probeSpec, error) {
	method := strings.ToUpper(strings.TrimSpace(raw.Method))
	if method == "" {
		method = "GET"
	}
	if !allowWrites {
		method = "GET" // tier 1: the dispatcher forces GET, period
	} else {
		switch method {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		default:
			return nil, fmt.Errorf("%w: method %q not allowed", ErrInvalidProbe, raw.Method)
		}
	}
	spec := &probeSpec{
		Method: method,
		URL:    strings.TrimSpace(raw.URL),
		Why:    truncate(strings.TrimSpace(raw.Why), probeMaxWhy),
		Expect: truncate(strings.TrimSpace(raw.Expect), probeMaxWhy),
		Body:   raw.Body,
	}
	if len(spec.Body) > probeMaxBody {
		spec.Body = spec.Body[:probeMaxBody]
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

// titleRe extracts the <title> for the structured digest.
var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// buildDigest renders the structured digest the model (and the stored
// transcript) sees instead of a raw body slice (v3 C6): shape first -
// status, length, content type, redirect, title, error signatures,
// set-cookie NAMES (never values), the response's cluster hash - then a
// brief whitespace-collapsed excerpt. clusterSize > 1 marks how many
// identical responses the run has seen (context-window protection).
func buildDigest(status int, h http.Header, body string, clusterSize int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "status=%d len=%d ctype=%s", status, len(body), orDash(h.Get("Content-Type")))
	if loc := h.Get("Location"); loc != "" {
		fmt.Fprintf(&b, " redirect→%s", truncate(loc, 120))
	}
	if m := titleRe.FindStringSubmatch(body); m != nil {
		if title := strings.Join(strings.Fields(m[1]), " "); title != "" {
			fmt.Fprintf(&b, " title=%s", truncate(title, 80))
		}
	}
	var sigs []string
	for _, p := range sigPatterns {
		if p.re.MatchString(body) {
			sigs = append(sigs, p.label)
		}
	}
	if len(sigs) > 0 {
		fmt.Fprintf(&b, " sigs=[%s]", strings.Join(sigs, "; "))
	}
	if names := cookieNames(h); len(names) > 0 {
		fmt.Fprintf(&b, " set-cookie=[%s]", strings.Join(names, ","))
	}
	fmt.Fprintf(&b, " hash=%s", bodyHash(body))
	if clusterSize > 1 {
		fmt.Fprintf(&b, " ×%d identical", clusterSize)
	}
	if exc := excerpt(body, 200); exc != "" {
		fmt.Fprintf(&b, "\n| %s", exc)
	}
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// excerpt collapses whitespace and truncates - the readable part of the
// digest, after all the structured fields.
func excerpt(body string, n int) string {
	return truncate(strings.Join(strings.Fields(body), " "), n)
}

// cookieNames returns Set-Cookie NAMES only - values never leave the run.
func cookieNames(h http.Header) []string {
	names := make([]string, 0, 4)
	for _, c := range h.Values("Set-Cookie") {
		name := strings.TrimSpace(strings.SplitN(c, "=", 2)[0])
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}
