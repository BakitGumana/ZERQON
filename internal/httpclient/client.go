// Package httpclient provides the shared rate-limited HTTP client used by
// every module. It wraps net/http with the scan token bucket, retries,
// stealth techniques (UA/referer rotation, header noise, human timing,
// auto-backoff, CAPTCHA actions, proxy pool), and a bounded body read.
package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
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
	url    string // "" = direct
	bad    bool   // marked during auto-backoff; rotated away from
}

// Client is the shared scan HTTP client.
type Client struct {
	bucket     *core.TokenBucket
	st         *core.ScanSettings
	targetHost string // host of the scan target; only these failures count

	mu      sync.Mutex
	entries []*proxyEntry
	pIdx    int
	rng     *rand.Rand

	failStreak    int    // consecutive transport failures against the target
	unreachable   bool   // fires once when the streak hits the threshold
	OnUnreachable func() // set by runners: cancel the scan on dead target
}

// maxConsecFails is the dead-target threshold: this many transport errors
// in a row (any request, any module) means the port is gone.
const maxConsecFails = 10

// noteFail bumps the consecutive-failure streak and fires OnUnreachable
// exactly once when the target looks dead.
func (c *Client) noteFail(rawURL string) {
	if !c.isTargetHost(rawURL) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failStreak++
	if c.failStreak >= maxConsecFails && !c.unreachable {
		c.unreachable = true
		if c.OnUnreachable != nil {
			go c.OnUnreachable()
		}
	}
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
func newTransport(settings *core.ScanSettings, proxyURL string) (*http.Transport, error) {
	t := &http.Transport{
		MaxIdleConns:        settings.Concurrency * 2,
		MaxConnsPerHost:     settings.Concurrency,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("httpclient: bad proxy %q: %w", proxyURL, err)
		}
		t.Proxy = http.ProxyURL(u)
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
	for _, p := range pool {
		t, err := newTransport(&st, p)
		if err != nil {
			return nil, err
		}
		if st.TLSRotate {
			// JA3 rotation runs over HTTP/1.1 only (see ja3.go); proxied
			// requests tunnel through CONNECT first.
			if p != "" {
				applyTLSRotateProxy(t, p, c.rng, false)
			} else {
				applyTLSRotate(t, c.rng, false)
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
		}
		if st.TLSRotate {
			if p != "" {
				applyTLSRotateProxy(t11, p, c.rng, false)
			} else {
				applyTLSRotate(t11, c.rng, false)
			}
		}
		redirPolicy := func(req *http.Request, via []*http.Request) error {
			if len(via) >= st.MaxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		}
		c.entries = append(c.entries, &proxyEntry{
			hc: &http.Client{
				Transport:     t,
				Timeout:       time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: redirPolicy,
			},
			hc11: &http.Client{
				Transport:     t11,
				Timeout:       time.Duration(st.Timeout * float64(time.Second)),
				CheckRedirect: redirPolicy,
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
			},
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
// is marked bad, the marks are cleared — a fully bad pool degrades to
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

// ri is a mutex-guarded random int — requests run concurrently.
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
		if c.st.HumanTiming {
			c.humanPause(ctx)
		}
		e := c.pick()
		body2 := c.padBody(method, body, headers)
		resp, err := c.sendWith(c.chooseClient(e, false), e, ctx, method, rawURL, body2, headers)
		if err != nil {
			lastErr = err
			if ctx.Err() == nil {
				failed = true // transport failure (refused/reset/timeout): dead-target tracking
			}
			continue // network error: retry
		}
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
		e := c.pick()
		resp, err := c.sendWith(c.chooseClient(e, true), e, ctx, http.MethodGet, rawURL, nil, headers)
		if err != nil {
			lastErr = err
			continue
		}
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
	defer resp.Body.Close()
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

// ErrCaptchaAbort is returned when captcha-action=abort and a challenge
// page was detected.
var ErrCaptchaAbort = fmt.Errorf("httpclient: aborted on captcha challenge")
