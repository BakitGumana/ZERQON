package tools

// What every in-process request tool shares: which client it dials with, and
// which hosts may see the run's session. These tools run on the console host,
// outside the sandbox's egress proxy, so both rules are enforced here.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/httpclient"
)

// NetPolicy is a run's outbound rules for in-process tools.
type NetPolicy struct {
	// Named are the hosts, CIDRs and wildcards the operator wrote down: only
	// these may resolve into private space.
	Named []string
	// Session are the hosts the run's session may be sent to.
	Session []string
	// NoTarget marks a session without a fixed target (chat): the operator
	// picks hosts as they go, so private space and the session stay usable on
	// direct calls. Metadata is still refused, and redirects still drop the
	// session.
	NoTarget bool
	// AuditPath is the sandbox proxy's audit file; refusals are logged beside
	// it. Empty = no log.
	AuditPath string
}

// BindNetwork applies the policy to the run. An error means no guarded client
// exists, and the run must not start.
func (e *Env) BindNetwork(p NetPolicy) error {
	rt, err := httpclient.NewTaskTransport(httpclient.TaskGuard{
		Named: p.Named, AnyHost: p.NoTarget, OnDeny: egress.HostDenyLog(p.AuditPath),
	})
	if err != nil {
		return fmt.Errorf("tools: bind network: %w", err)
	}
	e.HTTPClient = &http.Client{Transport: rt, Timeout: 60 * time.Second}
	e.SessionHosts = nil
	if !p.NoTarget {
		e.SessionHosts = append([]string{}, p.Session...) // non-nil even when empty: bound to nothing
	}
	return nil
}

// sessionAllowed reports whether the run's session may be sent to rawURL.
func (e *Env) sessionAllowed(rawURL string) bool {
	if e == nil {
		return false
	}
	return e.SessionHosts == nil || egress.HostMatches(e.SessionHosts, hostOfURL(rawURL))
}

// sessionHeaders returns the session headers for a request to rawURL: none
// when the host is not the session's, or when the run has no session. A cookie
// re-minted by a mid-run login replaces the original one.
func (e *Env) sessionHeaders(rawURL string) map[string]string {
	if !e.sessionAllowed(rawURL) {
		return nil
	}
	h := map[string]string{}
	e.Session.Apply(h)
	if live := e.Reauth.Cookie(); live != "" {
		h["Cookie"] = live
	}
	return h
}

// identityHeaders returns the login for one named identity: "" is anonymous,
// "a" the run's main session, "b" the second role's cookie.
func (e *Env) identityHeaders(who, rawURL string) (map[string]string, error) {
	if who == "" {
		return map[string]string{}, nil
	}
	if who != "a" && who != "b" {
		return nil, fmt.Errorf("session must be \"a\" or \"b\", not %q", who)
	}
	if !e.sessionAllowed(rawURL) {
		return nil, fmt.Errorf("%s is not one of this run's target hosts, so the run's login is not sent there", hostOfURL(rawURL))
	}
	h := map[string]string{}
	if who == "a" {
		h = e.sessionHeaders(rawURL)
	} else if e.Session != nil && strings.TrimSpace(e.Session.CookieB) != "" {
		h["Cookie"] = e.Session.CookieB
	}
	if len(h) == 0 {
		return nil, fmt.Errorf("this run has no session %q; the operator supplies it when starting the run", who)
	}
	return h, nil
}

// fillSession adds the session to req, never overriding a header the call set
// itself (that is what makes A/B role diffing work).
func (e *Env) fillSession(req *http.Request, explicit map[string]string) {
	for k, v := range e.sessionHeaders(req.URL.String()) {
		if !hasHeader(explicit, k) {
			req.Header.Set(k, v)
		}
	}
}

// sessionWithheld is the model-visible note for a request that went out
// without the session, so an anonymous answer is not misread as the logged-in
// one. Empty when nothing was held back.
func (e *Env) sessionWithheld(rawURL string) string {
	if e == nil || e.sessionAllowed(rawURL) || (e.Session.Empty() && e.Reauth.Cookie() == "") {
		return ""
	}
	return fmt.Sprintf("[note: the run's session was NOT sent - %s is not one of this run's target hosts, so this is an unauthenticated response]", hostOfURL(rawURL))
}

// requestClient returns the client for a request to rawURL: the run's guarded
// one, else the tool's own, else a plain one. Redirects that leave the
// original origin lose the session headers. onHop (optional) sees every hop.
func requestClient(env *Env, own *http.Client, timeout time.Duration, rawURL string, onHop func(string)) *http.Client {
	c := http.Client{Timeout: timeout}
	if own != nil {
		c = *own // copy: never mutate a shared client
	}
	if env != nil && env.HTTPClient != nil {
		c.Transport = env.HTTPClient.Transport
	}
	keys := sessionHeaderKeys(env)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if onHop != nil {
			onHop(req.URL.String())
		}
		if !keepsSession(rawURL, req.URL) {
			for k := range keys {
				req.Header.Del(k)
			}
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

// keepsSession reports whether a redirect from one URL to another may carry
// the session: the same origin, or the same host upgrading http to https.
func keepsSession(from string, to *url.URL) bool {
	origin := originOf(from)
	if origin == "" {
		return false
	}
	if originOf(to.String()) == origin {
		return true
	}
	return strings.HasPrefix(origin, "http://") && strings.EqualFold(to.Scheme, "https") &&
		strings.EqualFold(to.Hostname(), hostOfURL(from))
}

// landedAt is the URL that really served resp, or "" when no redirect moved
// the request away from rawURL.
func landedAt(resp *http.Response, rawURL string) string {
	if resp.Request == nil || resp.Request.Response == nil { // Response = the redirect that led here
		return ""
	}
	if final := resp.Request.URL.String(); final != rawURL {
		return final
	}
	return ""
}
