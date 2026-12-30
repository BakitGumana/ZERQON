// Package httpclient provides the shared rate-limited HTTP client used by
// every module. It wraps net/http with the scan token bucket, retries,
// stealth techniques (UA/referer rotation, header noise, human timing,
// auto-backoff, CAPTCHA actions, proxy pool), and a bounded body read.
package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
)

const (
	maxBodyBytes = 2 << 20 // 2 MiB per response
	maxRetries   = 2
	retryBackoff = 300 * time.Millisecond
)

// proxyEntry is one egress path: its own transport + clients so a pool of
// proxies gives real per-request IP rotation.
type proxyEntry struct {
	hc     *http.Client
	hc11   *http.Client // HTTP/1.1 forced (--rotate-protocol)
	hcnr   *http.Client // no-redirect variant for raw 3xx evidence
	hcnr11 *http.Client
	jar    *cookiejar.Jar // form-login session persistence (auth.go)
	url    string         // "" = direct
	bad    bool           // marked during auto-backoff; rotated away from
}

// Client is the shared scan HTTP client.
type Client struct {
	bucket     *core.TokenBucket
	hosts      *core.HostLimiter // per-host rate slice + breaker (v4 A4)
	st         *core.ScanSettings
	targetHost string // host of the scan target; only these failures count

	mu      sync.Mutex
	entries []*proxyEntry
	pIdx    int
	rng     *rand.Rand

	failStreak    int    // consecutive transport failures against the target
	unreachable   bool   // fires once when the streak hits the threshold
	probing       bool   // a liveness probe is running
	OnUnreachable func() // set by runners: cancel the scan on dead target

	scope *core.Scope // optional: when set, redirects may not leave the scope

	pins  *dnsPinner    // DNS pinning, enforced runs only (C9)
	guard *egress.Guard // dial guard: resolved addresses vs the never-list

	reauthMu sync.Mutex
	reauthed bool // session re-login ran at most once per scan (auth.go)
}

// SetScope attaches the scan scope so redirects cannot leave it (P0 audit
// H-1: the transport previously followed 30x to ANY host).
func (c *Client) SetScope(sc *core.Scope) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scope = sc
}

// EgressGuard exposes the client's dial guard so runners can register
// operator-named hosts beyond the configured target (a scope that spans
// several hosts, a test fixture the probes legitimately dial). Hosts
// registered here pass the PRIVATE-class never rules - never the absolute
// ones (metadata, link-local).
func (c *Client) EgressGuard() *egress.Guard {
	return c.guard
}

// SetCookies feeds an external session (a real browser's jar) into every
// client entry. This is how a solved bot challenge becomes a plain-HTTP
// session for the rest of the scan. Cookies without a path are scoped to /
// - a bare cookie dropped at /auth/login must still ride every request.
func (c *Client) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil || len(cookies) == 0 {
		return
	}
	normalized := make([]*http.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if ck == nil || ck.Name == "" {
			continue
		}
		cc := *ck
		if cc.Path == "" {
			cc.Path = "/"
		}
		normalized = append(normalized, &cc)
	}
	if len(normalized) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.jar != nil {
			e.jar.SetCookies(u, normalized)
		}
	}
}

// maxConsecFails is the dead-target threshold: this many transport errors
// in a row (any request, any module) means the port may be gone.
const maxConsecFails = 10

// probeWindow is how long a failing target gets to answer a liveness probe
// before the scan is cancelled; probeGap spaces the attempts out.
const (
	probeWindow = 90 * time.Second
	probeGap    = 5 * time.Second
)

// noteFail bumps the consecutive-failure streak. When it reaches the
// threshold the scan does not die at once: the rate is cut so a fragile
// server can recover, and a probe window (gentle probes for up to
// probeWindow) gives it a fair chance to answer again. A live server that
// drops connections under load used to end scans after ~60 requests; a
// truly dead port fails the whole window and gets cancelled.
func (c *Client) noteFail(rawURL string) {
	if !c.isTargetHost(rawURL) {
		return
	}
	c.mu.Lock()
	c.failStreak++
	if c.failStreak < maxConsecFails || c.unreachable || c.probing {
		c.mu.Unlock()
		return
	}
	c.probing = true
	c.mu.Unlock()

	// storm response: back the load off so the server can breathe
	c.bucket.Reduce(0.5)

	alive := c.probeWindow()

	c.mu.Lock()
	c.probing = false
	if alive {
		c.failStreak = 0
		c.mu.Unlock()
		log.Printf("httpclient: target dropped %d requests in a row but answered within the probe window - rate reduced, continuing scan", maxConsecFails)
		return
	}
	c.unreachable = true
	c.mu.Unlock()

	if c.OnUnreachable != nil {
		go c.OnUnreachable()
	}
}

// probeWindow keeps asking the target whether it is alive until the window
// runs out. School/small servers refuse connections under load for tens of
// seconds and then answer again; a single probe during a storm wrongly
// confirmed death.
func (c *Client) probeWindow() bool {
	deadline := time.Now().Add(probeWindow)
	for {
		if c.targetAlive() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(probeGap)
	}
}

// targetAlive probes the scan target to confirm a dead target before the
// scan is cancelled. It uses the scanner's OWN stealth transport: a probe on
// plain Go TLS is dropped by TLS-fingerprint filtering (observed: handshake
// timeout where curl succeeds), which would make "verify before cancel"
// verify false forever and keep killing throttled scans. ANY response - even
// 403/429 - proves the server is up.
func (c *Client) targetAlive() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	e := c.pick()
	_, err := c.sendWith(c.chooseClient(e, false), e, ctx,
		http.MethodGet, c.st.Target, nil, nil)
	if err != nil {
		return false
	}
	return true
}

func (c *Client) noteSuccess(rawURL string) {
	if !c.isTargetHost(rawURL) {
		return
	}
	c.mu.Lock()
	c.failStreak = 0
	c.mu.Unlock()
}

// isTargetHost reports whether rawURL points at the scan target. An empty
// target (unit tests) counts everything.
func (c *Client) isTargetHost(rawURL string) bool {
	if c.targetHost == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Host)
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	return host == c.targetHost
}

// newTransport builds an http.Transport for one proxy URL ("" = direct).
// guard (nil = unchecked, tests only) enforces the egress never-list on
// every resolved address the transport dials.
func newTransport(settings *core.ScanSettings, proxyURL string, pins *dnsPinner, guard *egress.Guard) (*http.Transport, error) {
	t := &http.Transport{
		MaxIdleConns:        settings.Concurrency * 2,
		MaxConnsPerHost:     settings.Concurrency,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// A custom DialTLSContext silently disables Go's automatic HTTP/2,
		// while our dial still OFFERS h2 in ALPN - a server that picks h2
		// then answers with binary HTTP/2 frames that the HTTP/1.1 loop
		// reads as "malformed HTTP response \x00\x00\x12\x04..." (seen live
		// against base44.app). Force the attempt so the h2 offer is honest:
		// negotiated h2 is spoken by the bundled http2 transport, and
		// http/1.1 falls through as before.
		ForceAttemptHTTP2: true,
	}
	// DNS pinning (v3 C9): enforced runs dial through the pinner - first
	// resolution wins for the client's lifetime. Enforced runs therefore
	// use the standard TLS stack; pinning is opt-in, unenforced runs keep
	// the stealth dialer untouched.
	if pins != nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pins.dial(ctx, d, network, addr, guard)
		}
	} else {
		// Every direct dial resolves through the guard: a redirect, a
		// rebinding answer or a discovered asset can never open a socket
		// to the never-list.
		t.DialContext = guardedDialer(guard, &net.Dialer{Timeout: 15 * time.Second})
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("httpclient: bad proxy %q: %w", proxyURL, err)
		}
		t.Proxy = http.ProxyURL(u)
	} else if !settings.TLSRotate && pins == nil {
		// direct + no rotation: race every resolved address on the standard
		// stack (multi-A-record targets may list a dead address); h2 stays
		// available as before
		t.DialTLSContext = dialPlainTLSContext(true, guard)
	}
	return t, nil
}

// New builds a client from scan settings.
func New(settings *core.ScanSettings) (*Client, error) {
	st := *settings // client owns its copy; the preset may mutate it
	if st.WAFEvasion {
		st.ApplyWAFEvasionPreset()
	}
	c := &Client{
		bucket: core.NewTokenBucket(st.Rate, 1, time.Duration(st.Jitter*float64(time.Second))),
		hosts:  core.NewHostLimiter(st.Rate, core.HostLimiterConfig{}),
		st:     &st,
		rng:    rand.New(rand.NewSource(time.Now().UnixNano())),
	}
	if st.UserAgent == "" {
		st.UserAgent = DefaultUA
	}
	// target host for dead-target tracking (third-party failures never count)
	if tu, terr := url.Parse(st.Target); terr == nil {
		c.targetHost = strings.ToLower(tu.Hostname())
	}

	pool := st.ProxyPool
	if len(pool) == 0 {
		pool = []string{st.Proxy} // single entry: "" (direct) or the configured proxy
	}
	// DNS pinning (v3 C9): on enforced runs the first resolution of every
	// host is pinned for the client's lifetime - a later dial can never
	// resolve to a different address, so a rebinding/rotating target can
	// not smuggle an "in-scope" hostname elsewhere. Unenforced runs are
	// untouched. Note: enforced runs use Go's standard TLS stack (no JA3
	// rotation) - the pin wraps the plain dialer.
	var pins *dnsPinner
	if st.EnforceScope {
		pins = &dnsPinner{pins: map[string]string{}}
	}
	c.pins = pins
	// Egress guard: every resolved address the client dials is checked
	// against the never-list (the named target is exempt from the
	// private-class rules - naming it IS the intent; metadata and
	// link-local stay denied for everyone). Closes the in-process half of
	// the egress asymmetry: the sandbox dialed through the proxy, the
	// scanner dialed the host NIC.
	guard := newEgressGuard(&st)
	c.guard = guard
	for _, p := range pool {
		t, err := newTransport(&st, p, pins, guard)
		if err != nil {
			return nil, err
		}
		if st.TLSRotate {
			// JA3 rotation runs over HTTP/1.1 only (see ja3.go); proxied
			// requests tunnel through CONNECT first.
			if p != "" {
				applyTLSRotateProxy(t, p, c.rng, false, guard)
			} else {
				applyTLSRotate(t, c.rng, false, guard)
			}
		}
		// HTTP/1.1-forced transport: a non-empty TLSNextProto map disables h2
		t11 := &http.Transport{
			MaxIdleConns:        st.Concurrency * 2,
			MaxConnsPerHost:     st.Concurrency,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		}
		if p != "" {
			u, err := url.Parse(p)
			if err != nil {
				return nil, fmt.Errorf("httpclient: bad proxy %q: %w", p, err)
			}
			t11.Proxy = http.ProxyURL(u)
		} else if !st.TLSRotate {
			// direct + no rotation: race addresses, but HTTP/1.1 only (see
			// TLSNextProto above) so no h2 in ALPN
			t11.DialTLSContext = dialPlainTLSContext(false, guard)
		}
		if st.TLSRotate {
			if p != "" {
				applyTLSRotateProxy(t11, p, c.rng, false, guard)
			} else {
				applyTLSRotate(t11, c.rng, false, guard)
			}
		}
		redirPolicy := func(req *http.Request, via []*http.Request) error {
			if len(via) >= st.MaxRedirects {
				return http.ErrUseLastResponse
			}
			// scope invariant: a redirect may never leave the authorized
			// target. The client keeps its own copy of the scope (built
			// from the same target); when set, every hop is checked.
			c.mu.Lock()
			sc := c.scope
			c.mu.Unlock()
			if sc != nil && !sc.InScope(req.URL.String()) {
				return fmt.Errorf("httpclient: redirect to %s leaves the authorized scope", req.URL)
			}
			return nil
		}
		jar, _ := cookiejar.New(nil) // per-entry jar: form login survives redirects
		c.entries = append(c.entries, &proxyEntry{
			hc: &http.Client{
				Transport:     t,
				Timeout:       time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: redirPolicy,
				Jar:           jar,
			},
			hc11: &http.Client{
				Transport:     t11,
				Timeout:       time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: redirPolicy,
				Jar:           jar,
			},
			hcnr: &http.Client{
				Transport: t,
				Timeout:   time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse // never follow: raw 3xx evidence
				},
			},
			hcnr11: &http.Client{
				Transport: t11,
				Timeout:   time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
				Jar: jar,
			},
			jar: jar,
			url: p,
		})
	}
	return c, nil
}

// chooseClient alternates the HTTP/1.1 and default (h2-capable) clients
// when --rotate-protocol is on.
func (c *Client) chooseClient(e *proxyEntry, noredirect bool) *http.Client {
	if c.st.RotateProtocol && c.ri(2) == 1 {
		if noredirect {
			return e.hcnr11
		}
		return e.hc11
	}
	if noredirect {
		return e.hcnr
	}
	return e.hc
}

// pick returns the next healthy proxy entry (round-robin). If every entry
// is marked bad, the marks are cleared - a fully bad pool degrades to
// retrying rather than refusing.
func (c *Client) pick() *proxyEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.entries)
	for i := 0; i < n; i++ {
		e := c.entries[c.pIdx%n]
		c.pIdx++
		if !e.bad {
			return e
		}
	}
	for _, e := range c.entries {
		e.bad = false
	}
	return c.entries[0]
}

// markBad flags the entry a failing request used (auto-backoff).
func (c *Client) markBad(e *proxyEntry) {
	if len(c.entries) <= 1 {
		return
	}
	c.mu.Lock()
	e.bad = true
	c.mu.Unlock()
}

// ri is a mutex-guarded random int - requests run concurrently.
func (c *Client) ri(n int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rng.Intn(n)
}

// Do performs one request: rate-limit, stealth pauses, send, capture,
// retry on transient failures with auto-backoff and CAPTCHA handling.
func (c *Client) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	var lastErr error
	var failed bool
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 { // transient failure: brief backoff then retry
			select {
			case <-time.After(retryBackoff * time.Duration(attempt)):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err := c.bucket.Wait(ctx); err != nil {
			return nil, err
		}
		// per-host gate (v4 A4): a hostile/dead host pauses ITSELF, never the scan
		if err := c.hosts.Gate(ctx, rawURL, c.st.Rate); err != nil {
			if errors.Is(err, core.ErrHostCircuitOpen) {
				// the breaker tripped on repeated failures against this host:
				// count toward dead-target tracking so a truly dead target is
				// still reported (and a throttled one rescued by the probe)
				c.noteFail(rawURL)
			}
			return nil, err
		}
		if c.st.HumanTiming {
			c.humanPause(ctx)
		}
		e := c.pick()
		body2 := c.padBody(method, body, headers)
		resp, err := c.sendWith(c.chooseClient(e, false), e, ctx, method, rawURL, body2, headers)
		if err != nil {
			lastErr = err
			c.hosts.Release(rawURL, false) // transport failure: breaker counts it
			if ctx.Err() == nil {
				failed = true // transport failure (refused/reset/timeout): dead-target tracking
			}
			continue // network error: retry
		}
		// ANY HTTP response proves the host is alive: a payload-triggered 500
		// is scan DATA (error-based detection), never a breaker failure. The
		// auto-backoff path above handles rate-limit statuses separately.
		c.hosts.Release(rawURL, true)
		c.noteSuccess(rawURL)

		// Auto-backoff: blocked/rate-limited → pause, reduce rate, rotate away.
		if c.st.AutoBackoff && attempt < maxRetries &&
			(resp.Status == 403 || resp.Status == 429 || resp.Status == 503) {
			c.markBad(e)
			c.bucket.Reduce(0.5)
			lastErr = fmt.Errorf("httpclient: backoff on %d", resp.Status)
			c.backoffPause(ctx)
			continue
		}

		// CAPTCHA interstitial handling.
		if c.st.CaptchaAction != "" && c.st.CaptchaAction != "skip" && hasCaptchaMarker(resp.Body) {
			if c.st.CaptchaAction == "abort" {
				return nil, ErrCaptchaAbort
			}
			// pause: wait and retry once via the retry loop
			c.backoffPause(ctx)
			lastErr = fmt.Errorf("httpclient: captcha challenge (action=pause)")
			continue
		}

		// session expiry: a 401/403 during an authenticated scan triggers
		// ONE re-login, then the retry rides the fresh session
		if (resp.Status == 401 || resp.Status == 403) && attempt < maxRetries {
			c.maybeReLogin(ctx, resp.Status)
			continue
		}

		if resp.Status >= 500 && attempt < maxRetries {
			lastErr = fmt.Errorf("httpclient: server error %d", resp.Status)
			continue
		}
		return resp, nil
	}
	if failed && ctx.Err() == nil {
		c.noteFail(rawURL) // one failed REQUEST (all retries exhausted) = one streak step
	}
	return nil, lastErr
}

// Get is a shorthand for Do(ctx, http.MethodGet, ...).
func (c *Client) Get(ctx context.Context, rawURL string, headers map[string]string) (*core.Probe, error) {
	return c.Do(ctx, http.MethodGet, rawURL, nil, headers)
}

// GetNoRedirect fetches without following redirects, so 3xx Location
// headers are visible as evidence.
func (c *Client) GetNoRedirect(ctx context.Context, rawURL string, headers map[string]string) (*core.Probe, error) {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := c.bucket.Wait(ctx); err != nil {
			return nil, err
		}
		if err := c.hosts.Gate(ctx, rawURL, c.st.Rate); err != nil {
			if errors.Is(err, core.ErrHostCircuitOpen) {
				c.noteFail(rawURL) // keep dead-target tracking alive (see Do)
			}
			return nil, err // per-host breaker open: skip, not block (I1)
		}
		e := c.pick()
		resp, err := c.sendWith(c.chooseClient(e, true), e, ctx, http.MethodGet, rawURL, nil, headers)
		if err != nil {
			lastErr = err
			c.hosts.Release(rawURL, false)
			continue
		}
		c.hosts.Release(rawURL, true) // any response = host alive (see Do)
		c.noteSuccess(rawURL)
		return resp, nil
	}
	if ctx.Err() == nil {
		c.noteFail(rawURL)
	}
	return nil, lastErr
}

// sendWith sends through the given client (hc = following, hcnr = raw 3xx).
// e carries the transport/proxy used (for auto-backoff marking).
func (c *Client) sendWith(hc *http.Client, e *proxyEntry, ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	var rdr io.Reader
	if body != nil {
		if c.st.Chunked {
			// hide the concrete reader type so net/http cannot set
			// ContentLength and must use chunked transfer encoding
			rdr = struct{ io.Reader }{bytes.NewReader(body)}
		} else {
			rdr = bytes.NewReader(body)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent())
	if c.st.RotateReferer {
		if ref := c.referer(); ref != "" {
			req.Header.Set("Referer", ref)
		}
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v // net/http ignores Host in the header map
			continue
		}
		req.Header.Set(k, v)
	}
	if c.st.AuthCookie != "" {
		// raw-cookie auth: default for target-host requests so modules test
		// as the authenticated user. Presence check (not value check): a
		// module passing headers {"Cookie": ""} deliberately opts OUT to
		// fetch as anonymous for access-control differentials.
		if _, ok := headers["Cookie"]; !ok {
			if u, uerr := url.Parse(rawURL); uerr == nil && strings.EqualFold(u.Hostname(), c.targetHost) {
				req.Header.Set("Cookie", c.st.AuthCookie)
			}
		}
	}
	if c.st.AuthBearer != "" || len(c.st.AuthHeaders) > 0 {
		if u, uerr := url.Parse(rawURL); uerr == nil && strings.EqualFold(u.Hostname(), c.targetHost) {
			if c.st.AuthBearer != "" && !hasHeaderFold(headers, "Authorization") {
				req.Header.Set("Authorization", "Bearer "+c.st.AuthBearer)
			}
			for k, v := range c.st.AuthHeaders {
				if k == "" || strings.EqualFold(k, "Host") || hasHeaderFold(headers, k) {
					continue
				}
				req.Header.Set(k, v)
			}
		}
	}
	if c.st.RandomizeHeaders {
		// noise fills gaps only: explicit module headers always win
		for k, v := range c.noiseHeaders() {
			if req.Header.Get(k) == "" {
				req.Header.Set(k, v)
			}
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	limited := io.LimitReader(resp.Body, maxBodyBytes)
	b, err := io.ReadAll(limited)
	if err != nil && ctx.Err() == nil {
		// A truncated body is still usable evidence; only bail on hard errors.
		return nil, fmt.Errorf("httpclient: read body: %w", err)
	}
	return &core.Probe{Status: resp.StatusCode, Headers: resp.Header, Body: string(b)}, nil
}

func (c *Client) userAgent() string {
	if !c.st.RotateUA {
		return c.st.UserAgent
	}
	return userAgents[c.ri(len(userAgents))]
}

// hasHeaderFold reports whether the caller already set a header, so injected
// session headers never override an explicit module choice.
func hasHeaderFold(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// ErrCaptchaAbort is returned when captcha-action=abort and a challenge
// page was detected.
var ErrCaptchaAbort = fmt.Errorf("httpclient: aborted on captcha challenge")
