// Package httpclient provides the shared rate-limited HTTP client used by
// every module. It wraps net/http with the scan token bucket, retries,
// UA handling, and a bounded response body read.
package httpclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

const (
	maxBodyBytes = 2 << 20 // 2 MiB per response
	maxRetries   = 2
	retryBackoff = 300 * time.Millisecond
)

// Client is the shared scan HTTP client.
type Client struct {
	hc       *http.Client
	hcnr     *http.Client // no-redirect variant for raw 3xx evidence
	bucket   *core.TokenBucket
	ua       string
	rotateUA bool
	rng      *rand.Rand
}

// New builds a client from scan settings.
func New(settings *core.ScanSettings) (*Client, error) {
	transport := &http.Transport{
		MaxIdleConns:        settings.Concurrency * 2,
		MaxConnsPerHost:     settings.Concurrency,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if settings.Proxy != "" {
		u, err := url.Parse(settings.Proxy)
		if err != nil {
			return nil, fmt.Errorf("httpclient: bad proxy: %w", err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	ua := settings.UserAgent
	if ua == "" {
		ua = DefaultUA
	}
	return &Client{
		hc: &http.Client{
			Transport: transport,
			Timeout:   time.Duration(settings.Timeout * float64(time.Second)),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= settings.MaxRedirects {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		hcnr: &http.Client{
			Transport: transport,
			Timeout:   time.Duration(settings.Timeout * float64(time.Second)),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // never follow: raw 3xx evidence
			},
		},
		bucket:   core.NewTokenBucket(settings.Rate, 1, time.Duration(settings.Jitter*float64(time.Second))),
		ua:       ua,
		rotateUA: settings.RotateUA,
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
	}, nil
}

// Do performs one request: rate-limit, send, capture, retry on transient
// failures. Returned probe is always non-nil when err is nil.
func (c *Client) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	var lastErr error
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
		resp, err := c.sendWith(c.hc, ctx, method, rawURL, body, headers)
		if err != nil {
			lastErr = err
			continue // network error: retry
		}
		if resp.Status >= 500 && attempt < maxRetries {
			lastErr = fmt.Errorf("httpclient: server error %d", resp.Status)
			continue
		}
		return resp, nil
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
		resp, err := c.sendWith(c.hcnr, ctx, http.MethodGet, rawURL, nil, headers)
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func (c *Client) send(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	return c.sendWith(c.hc, ctx, method, rawURL, body, headers)
}

func (c *Client) sendWith(hc *http.Client, ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent())
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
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
	_ = time.Since(start) // timing retained for future metrics
	return &core.Probe{Status: resp.StatusCode, Headers: resp.Header, Body: string(b)}, nil
}

func (c *Client) userAgent() string {
	if !c.rotateUA {
		return c.ua
	}
	return userAgents[c.rng.Intn(len(userAgents))]
}

// DefaultUA is sent when no explicit UA is configured.
const DefaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

var userAgents = []string{
	DefaultUA,
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0",
}
