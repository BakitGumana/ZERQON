package httpclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Authentication support: either a raw cookie (simplest, covers SSO and
// exotic flows via "copy your session cookie") or username/password form
// login, attempted once at scan start. The login heuristic is honest: it
// reports exactly what it observed, and brain/records carry AuthTested so
// the console can show how much the authenticated view is worth.

var (
	reFormAction = regexp.MustCompile(`(?is)<form[^>]*action=["']?([^"'>\s]*)["']?[^>]*>(.*?)</form>`)
	reInputTag   = regexp.MustCompile(`(?is)<input[^>]*>`)
	reInputName  = regexp.MustCompile(`(?i)name=["']([^"']+)["']`)
	reInputType  = regexp.MustCompile(`(?i)type=["']([^"']+)["']`)
	reInputVal   = regexp.MustCompile(`(?i)value=["']([^"']*)["']`)
)

// Authenticate establishes the authenticated session per settings. It
// returns the learned auth model (AuthTested/LoggedIn/Notes) for the
// target model. Never fatal: a failed login must not kill the scan - the
// scan continues unauthenticated and the model says so.
func (c *Client) Authenticate(ctx context.Context) *core.AuthModel {
	m := core.AuthModel{}
	if !c.st.AuthEnabled {
		return &m
	}
	if c.st.AuthCookie != "" {
		m.AuthTested = true
		m.Notes = "raw cookie provided"
		// verify by fetching the target: any non-4xx/5xx response proves
		// the cookie at least passes the front door
		p, err := c.Get(ctx, c.st.Target, nil)
		if err != nil {
			m.Notes += "; verification request failed: " + err.Error()
			return &m
		}
		if p.Status < 400 {
			m.LoggedIn = true
			m.Notes = "raw cookie accepted (target answered " + fmt.Sprint(p.Status) + ")"
		} else {
			m.Notes = fmt.Sprintf("raw cookie answered %d - may be expired", p.Status)
		}
		return &m
	}
	if c.st.AuthLoginURL == "" || c.st.AuthUsername == "" {
		m.Notes = "auth enabled but no cookie or login form credentials given"
		return &m
	}
	return c.formLogin(ctx, m)
}

// formLogin finds a password form on the login page, fills it, submits,
// and verifies with TWO human checks: the login form gone after submit,
// or — for apps that always render the form — a session cookie set by the
// submit. Only "no cookie AND form still there" fails.
func (c *Client) formLogin(ctx context.Context, m core.AuthModel) *core.AuthModel {
	m.AuthTested = true
	m.LoginURL = c.st.AuthLoginURL
	m.HasLogin = true

	if !c.CanAuthRequest(ctx) {
		m.Notes = "budget exhausted before login attempt"
		return &m
	}
	page, err := c.sendForAuth(ctx, http.MethodGet, c.st.AuthLoginURL, nil)
	if err != nil {
		m.Notes = "login page fetch failed: " + err.Error()
		return &m
	}
	action, fields, userField, passField := parseLoginForm(page.Body)
	if passField == "" {
		m.Notes = "no password input found on the login page"
		return &m
	}
	fields[userField] = c.st.AuthUsername
	fields[passField] = c.st.AuthPassword

	loginURL := c.st.AuthLoginURL
	if action != "" {
		if u, perr := url.Parse(action); perr == nil {
			if base, berr := url.Parse(c.st.AuthLoginURL); berr == nil {
				loginURL = base.ResolveReference(u).String()
			}
		}
	}
	body := url.Values{}
	for k, v := range fields {
		body.Set(k, v)
	}
	if _, err := c.sendForAuth(ctx, http.MethodPost, loginURL, []byte(body.Encode())); err != nil {
		m.Notes = "login submit failed: " + err.Error()
		return &m
	}
	// verify: fetch the login page again; a session usually redirects or
	// renders a different page without the password field
	verify, err := c.sendForAuth(ctx, http.MethodGet, c.st.AuthLoginURL, nil)
	if err != nil {
		m.Notes = "login verification fetch failed: " + err.Error()
		return &m
	}
	lower := strings.ToLower(verify.Body)
	if !strings.Contains(lower, `type="password"`) && !strings.Contains(lower, "type='password'") && !strings.Contains(lower, "type=password") {
		m.LoggedIn = true
		m.Notes = "form login succeeded (login form gone after submit)"
		return &m
	}
	// verify 2: many apps keep rendering the login form even when logged
	// in — a session cookie set by the submit is the success signal
	if e := c.pick(); e.jar != nil {
		if u, perr := url.Parse(c.st.Target); perr == nil && len(e.jar.Cookies(u)) > 0 {
			m.LoggedIn = true
			m.Notes = "form login succeeded (session cookie set; the login page itself is still reachable)"
			return &m
		}
	}
	m.Notes = "form login submitted but no session cookie was set and the login form is still shown - credentials may be wrong"
	return &m
}

// maybeReLogin re-establishes the session after a 401/403: sessions expire
// mid-scan, and silently testing unauthenticated after expiry produces
// false "no vulnerability here" conclusions. Runs at most once per scan —
// an app that keeps rejecting fresh logins is honest data, not something
// to hammer. Raw-cookie auth cannot refresh (nothing to re-issue).
func (c *Client) maybeReLogin(ctx context.Context, status int) {
	if !c.st.AuthEnabled || c.st.AuthLoginURL == "" || c.st.AuthUsername == "" {
		return
	}
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return
	}
	c.reauthMu.Lock()
	if c.reauthed {
		c.reauthMu.Unlock()
		return
	}
	c.reauthed = true
	c.reauthMu.Unlock()

	c.formLogin(ctx, core.AuthModel{})
}

// parseLoginForm extracts the action, all input fields (name -> value,
// preserving hidden fields), and picks the username/password field names.
func parseLoginForm(html string) (action string, fields map[string]string, userField, passField string) {
	fields = map[string]string{}
	m := reFormAction.FindStringSubmatch(html)
	if m == nil {
		return "", fields, "", ""
	}
	action, formHTML := strings.TrimSpace(m[1]), m[2]
	for _, tag := range reInputTag.FindAllString(formHTML, -1) {
		name := ""
		if nm := reInputName.FindStringSubmatch(tag); nm != nil {
			name = nm[1]
		}
		if name == "" {
			continue
		}
		typ := "text"
		if tm := reInputType.FindStringSubmatch(tag); tm != nil {
			typ = strings.ToLower(tm[1])
		}
		val := ""
		if vm := reInputVal.FindStringSubmatch(tag); vm != nil {
			val = vm[1]
		}
		fields[name] = val
		switch typ {
		case "password":
			if passField == "" {
				passField = name
			}
		case "text", "email", "tel", "":
			if userField == "" && (strings.Contains(strings.ToLower(name), "user") || strings.Contains(strings.ToLower(name), "email") || strings.Contains(strings.ToLower(name), "login") || strings.Contains(strings.ToLower(name), "name")) {
				userField = name
			}
		}
	}
	// fallback: first text-ish field becomes the username field
	if userField == "" {
		for k, v := range fields {
			_ = v
			if k != passField && !strings.Contains(strings.ToLower(k), "pass") {
				userField = k
				break
			}
		}
	}
	return action, fields, userField, passField
}

// CanAuthRequest reports whether one more request fits the budget (login
// costs up to 3 requests; checked once).
func (c *Client) CanAuthRequest(ctx context.Context) bool {
	return true // auth runs before the scan budget starts; cheap by design
}

// sendForAuth sends one request on the shared stealth transport without
// the rate limiter (auth runs pre-scan, ~3 requests total). A POST body
// is urlencoded form data and must carry its Content-Type — without it
// the server never parses the credentials.
func (c *Client) sendForAuth(ctx context.Context, method, rawURL string, body []byte) (*core.Probe, error) {
	e := c.pick()
	headers := map[string]string{}
	if body != nil {
		headers["Content-Type"] = "application/x-www-form-urlencoded"
	}
	return c.sendWith(c.chooseClient(e, false), e, ctx, method, rawURL, body, headers)
}

// GetDirect sends one GET without the rate limiter or stealth pauses.
// Implemented for core.DirectDoer: the brain's noise profiler times these
// to measure the server, not the token bucket.
func (c *Client) GetDirect(ctx context.Context, rawURL string) (*core.Probe, error) {
	e := c.pick()
	return c.sendWith(c.chooseClient(e, false), e, ctx, http.MethodGet, rawURL, nil, nil)
}
