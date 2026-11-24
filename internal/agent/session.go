package agent

// Sessions (v3 C8): the operator's own session for their own target.
// Supplied per run through the start body, held in memory only, never in
// a prompt, never in the transcript, never persisted. Three pieces:
//
//	injection   — cookie/bearer/custom headers ride every probe
//	canary      — before the first authed probe and every 15 steps, GET
//	              the target root; 401/403 or a login redirect means the
//	              session died: re-authenticate (credentials supplied) or
//	              continue unauthenticated, loudly
//	role diff   — in A/B mode every GET is replayed as the other roles;
//	              a material response difference between roles is a
//	              suspected broken-authorization finding

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Roles for A/B diffing.
const (
	RoleA    = "a"
	RoleB    = "b"
	RoleAnon = "anon"
)

// canaryEvery is the session-canary cadence (steps).
const canaryEvery = 15

// SessionCredentials is one run's authenticated view. Memory-only.
type SessionCredentials struct {
	CookieA  string            // raw Cookie header — role A (primary)
	CookieB  string            // raw Cookie header — role B (A/B diffing)
	Bearer   string            // Authorization: Bearer
	Headers  map[string]string // extra headers (X-API-Key, …)
	LoginURL string            // form login page for re-authentication
	Username string
	Password string
}

// cookieFor returns the cookie header for one role.
func (s *SessionCredentials) cookieFor(role string) string {
	if s == nil {
		return ""
	}
	switch role {
	case RoleB:
		return s.CookieB
	case RoleAnon:
		return ""
	default:
		return s.CookieA
	}
}

// empty reports whether there is anything to inject.
func (s *SessionCredentials) empty() bool {
	return s == nil || (s.CookieA == "" && s.Bearer == "" && len(s.Headers) == 0)
}

// applySession injects the primary role's credentials into a probe's
// header map, never overriding an explicit header the probe carries.
func (a *Agent) applySession(headers map[string]string) {
	if a.session == nil || !a.sessionActive {
		return
	}
	has := func(name string) bool {
		for k := range headers {
			if strings.EqualFold(k, name) {
				return true
			}
		}
		return false
	}
	if !has("Cookie") && a.session.CookieA != "" {
		headers["Cookie"] = a.session.CookieA
	}
	if !has("Authorization") && a.session.Bearer != "" {
		headers["Authorization"] = "Bearer " + a.session.Bearer
	}
	for k, v := range a.session.Headers {
		if strings.TrimSpace(k) != "" && !has(k) {
			headers[k] = v
		}
	}
}

// checkSession is the canary: GET the target root with the session and
// judge it. Cadence: the first authed step, then every canaryEvery steps.
func (a *Agent) checkSession(ctx context.Context, opts Options, step int) {
	if a.session == nil || !a.sessionActive || a.session.CookieA == "" {
		return
	}
	if step != 1 && step%canaryEvery != 0 {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+10*time.Second)
	defer cancel()
	hdrs := map[string]string{"Cookie": a.session.CookieA}
	if a.session.Bearer != "" {
		hdrs["Authorization"] = "Bearer " + a.session.Bearer
	}
	pr, err := a.http.Do(callCtx, "GET", a.target, nil, hdrs)
	if err != nil {
		return // transport trouble says nothing about the session
	}
	lost := pr.Status == 401 || pr.Status == 403
	if !lost {
		if loc := strings.ToLower(pr.Headers.Get("Location")); strings.Contains(loc, "login") ||
			strings.Contains(loc, "signin") || strings.Contains(loc, "sign-in") || strings.Contains(loc, "auth") {
			lost = true
		}
	}
	if !lost {
		line := fmt.Sprintf("session canary OK (step %d)", step)
		_ = a.store.AddAgentLogKind(opts.ScanID, EventCanary, step, "GET", a.target, line, pr.Status, "", "")
		a.emit(opts.Emitter, "scan", opts.ScanID, EventCanary, line, a.target, step, pr.Status)
		return
	}
	// the session died: re-authenticate when credentials were supplied
	if a.session.LoginURL != "" && a.session.Username != "" {
		if cookie, lerr := a.formLogin(ctx); lerr == nil && cookie != "" {
			a.session.CookieA = cookie
			line := "session lost — re-authenticated"
			_ = a.store.AddAgentLogKind(opts.ScanID, EventCanary, step, "POST", a.session.LoginURL, line, 0, "", "")
			a.emit(opts.Emitter, "scan", opts.ScanID, EventCanary, line, a.session.LoginURL, step, 0)
			return
		}
	}
	a.sessionActive = false
	line := "session lost — continuing unauthenticated (findings from here reflect the anonymous view)"
	_ = a.store.AddAgentLogKind(opts.ScanID, EventCanary, step, "GET", a.target, line, 0, "", "")
	a.emit(opts.Emitter, "scan", opts.ScanID, EventCanary, line, a.target, step, 0)
}

// formLogin performs the operator-supplied form login and returns the
// session cookie the response set. Common username/password field names
// are both populated — harmless for the real one, covers the usuals.
func (a *Agent) formLogin(ctx context.Context) (string, error) {
	if strings.TrimSpace(a.session.LoginURL) == "" {
		return "", fmt.Errorf("no login url")
	}
	form := url.Values{}
	form.Set("username", a.session.Username)
	form.Set("user", a.session.Username)
	form.Set("password", a.session.Password)
	form.Set("pass", a.session.Password)
	callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+15*time.Second)
	defer cancel()
	pr, err := a.http.Do(callCtx, "POST", a.session.LoginURL, []byte(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return "", err
	}
	for _, c := range pr.Headers.Values("Set-Cookie") {
		pair := strings.SplitN(c, ";", 2)[0]
		if strings.Contains(pair, "=") && len(pair) > 4 {
			return pair, nil
		}
	}
	return "", fmt.Errorf("login set no session cookie")
}

// roleDiff replays a dispatched GET as the other configured roles and
// raises a suspected authorization finding when the responses diverge.
// Variant sends are separate transcript rows; they never count as steps.
func (a *Agent) roleDiff(ctx context.Context, opts Options, step int, spec *probeSpec, primary *probeResult, res *Result) {
	if a.session == nil || primary == nil || spec.Method != "GET" {
		return
	}
	if len(opts.Roles) < 2 {
		return // single role: no diffing
	}
	path := pathOf(spec.URL)
	for _, role := range opts.Roles {
		if role == RoleA || role == "" {
			continue
		}
		hdrs := map[string]string{}
		if cookie := a.session.cookieFor(role); cookie != "" {
			hdrs["Cookie"] = cookie
		}
		if a.session.Bearer != "" {
			hdrs["Authorization"] = "Bearer " + a.session.Bearer
		}
		var body []byte
		if spec.Body != "" {
			body = []byte(spec.Body)
		}
		callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+15*time.Second)
		probe, err := a.http.Do(callCtx, "GET", spec.URL, body, hdrs)
		cancel()
		why := fmt.Sprintf("role %s diff for step %d", role, step)
		status, snippet := 0, ""
		if err == nil {
			status = probe.Status
			snippet = buildDigest(status, probe.Headers, probe.Body, 0)
		}
		_ = a.store.AddAgentLogKind(opts.ScanID, EventProbe, step, "GET", spec.URL, why, status, snippet, errStr(err))
		a.emit(opts.Emitter, "scan", opts.ScanID, EventProbe, why, spec.URL, step, status)
		if err != nil {
			continue
		}

		diff := probe.Status != primary.Status
		if !diff {
			d := len(primary.Body) - len(probe.Body)
			if d < 0 {
				d = -d
			}
			diff = d >= 64
		}
		if !diff {
			continue
		}
		key := "role-diff|" + path
		if a.roleSeen[key] {
			continue // one role-diff finding per path per run
		}
		a.roleSeen[key] = true
		title := truncate("[AI agent] role-diff on "+path, 160)
		desc := truncate(fmt.Sprintf("role %s saw status %d (len %d) while role a saw %d (len %d) on %s — possible broken authorization; confirm which role should see what.",
			role, probe.Status, len(probe.Body), primary.Status, len(primary.Body), spec.URL), 300)
		f := &core.Finding{
			ID:          uuid.NewString(),
			ScanID:      opts.ScanID,
			Title:       title,
			Severity:    core.SevLow,
			Verdict:     core.VerdictSuspected,
			Confidence:  0.6,
			Asset:       truncate(spec.URL, 200),
			Module:      "ai_agent",
			Description: desc,
			Remediation: "Fetch the URL as each role in the Repeater and compare; the agent's diff is a lead, not a verdict.",
			Tags:        []string{"ai-agent", "role-diff", "authz", "unverified"},
			Fingerprint: agentFingerprint(key, spec.URL),
			Evidence: []core.Evidence{
				{Kind: "request", Content: fmt.Sprintf("GET %s (role %s)", spec.URL, role),
					Metadata: map[string]string{"step": itoa(step), "why": spec.Why}},
				{Kind: "response", Content: truncate(probe.Body, 400),
					Metadata: map[string]string{"status": itoa(probe.Status), "role": role}},
				{Kind: "response", Content: truncate(primary.Body, 400),
					Metadata: map[string]string{"status": itoa(primary.Status), "role": RoleA}},
				{Kind: "note", Content: curlFor("GET", spec.URL, "", nil),
					Metadata: map[string]string{"format": "curl"}},
			},
		}
		if err := a.store.AddFinding(f); err == nil {
			res.Discoveries++
			a.found = append(a.found, discoveryRec{url: spec.URL, title: f.Title})
			line := f.Title + " — " + desc
			_ = a.store.AddAgentLogKind(opts.ScanID, EventFind, step, "GET", spec.URL, line, probe.Status, "", "")
			a.emit(opts.Emitter, "scan", opts.ScanID, EventFind, line, spec.URL, step, probe.Status)
		}
		break // one diff per probe
	}
}

// errStr maps an error to its message (empty when nil).
func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

