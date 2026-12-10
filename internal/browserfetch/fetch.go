// Package browserfetch renders a URL through a real Chrome-family browser.
// It exists for one job: hosts that answer plain HTTP clients with a
// bot-mitigation interstitial (Vercel's challenge, Cloudflare's "just a
// moment"). A real browser solves the challenge, the DOM the app actually
// serves comes back, and its cookie jar is handed to the scraper so the rest
// of the run stays plain HTTP.
//
// The tool fails closed: without an installed browser it returns an error,
// never a fabricated page.
package browserfetch

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
)

// Fetcher is a one-shot renderer: every Fetch launches a throwaway headless
// browser and tears it down. That costs ~1s, but it is only ever called after
// the HTTP client was challenged — it must not leave a browser process behind
// between campaigns.
type Fetcher struct {
	execPath string
	timeout  time.Duration
}

// New discovers an installed Chrome/Edge. It returns an error when none is
// available so the caller can report the wall honestly.
func New() (*Fetcher, error) {
	p, ok := vuln.BrowserPath()
	if !ok {
		return nil, fmt.Errorf("no Chrome/Edge installed — browser fallback unavailable")
	}
	return &Fetcher{execPath: p, timeout: 30 * time.Second}, nil
}

// Fetch navigates to rawURL, waits for the document to settle, and returns
// the rendered DOM plus the browser's cookies.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, headers map[string]string) (*scraper.BrowserResponse, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("browserfetch: empty url")
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(f.execPath),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.WSURLReadTimeout(45*time.Second),
	)
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	defer allocCancel()
	bctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	runCtx, runCancel := context.WithTimeout(bctx, f.timeout)
	defer runCancel()

	// Headless UA is a bot tell: Vercel hands HeadlessChrome the checkpoint.
	// Report the same browser minus the "Headless" token.
	if ua, uerr := chromedp.Run(runCtx, chromedp.Evaluate[string]("navigator.userAgent")); uerr == nil && ua != "" {
		realUA := strings.ReplaceAll(ua, "Headless", "")
		if realUA != ua {
			nop := emulation.SetUserAgentOverrideParams{UserAgent: realUA}
			_ = chromedp.Do(runCtx, voidCommand(emulation.SetUserAgentOverride, nop))
		}
	}

	// Extra session headers (operator cookie/bearer) only apply when given.
	if len(headers) > 0 {
		nh := network.Headers{}
		for k, v := range headers {
			nh[k] = v
		}
		if err := chromedp.Do(runCtx, voidCommand(network.Enable, network.EnableParams{}),
			voidCommand(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{
				Headers: nh,
			})); err != nil {
			return nil, fmt.Errorf("browserfetch headers: %w", err)
		}
	}

	// NavigateResponse waits for the load event and reports the document's
	// HTTP status — the scraper needs it to tell a wall from real content.
	resp, err := chromedp.Run(runCtx, chromedp.NavigateResponse(rawURL))
	if err != nil {
		return nil, fmt.Errorf("browserfetch navigate: %w", err)
	}

	// A challenge page runs its proof-of-work and reloads itself; the SPA
	// hydrates after that. Poll until the DOM stops looking like a wall
	// (bounded) instead of snapshotting too early.
	var body string
	deadline := time.Now().Add(10 * time.Second)
	for {
		body, _ = chromedp.Run(runCtx, chromedp.Evaluate[string](`document.documentElement ? document.documentElement.outerHTML : ""`))
		if !isChallengeDOM(body) || time.Now().After(deadline) {
			break
		}
		if err := chromedp.Do(runCtx, chromedp.Sleep(750*time.Millisecond)); err != nil {
			break
		}
	}

	finalURL, err := chromedp.Run(runCtx, chromedp.Location())
	if err != nil {
		finalURL = rawURL
	}
	contentType, _ := chromedp.Run(runCtx, chromedp.Evaluate[string](`document.contentType || "text/html"`))
	cookies, err := allCookies(runCtx)
	if err != nil {
		return nil, fmt.Errorf("browserfetch cookies: %w", err)
	}
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	status := 200
	if resp != nil && resp.Status != 0 {
		status = int(resp.Status)
	}
	// A solved challenge reloads the page: report the FINAL navigation's
	// status, not the first 403/429 the wall served.
	if !isChallengeDOM(body) {
		if nav, nerr := chromedp.Run(runCtx, chromedp.Evaluate[int](`(() => {
			const n = performance.getEntriesByType("navigation")[0];
			return n && n.responseStatus ? n.responseStatus : 0;
		})()`)); nerr == nil && nav > 0 {
			status = nav
		}
	}
	return &scraper.BrowserResponse{
		Status:      status,
		ContentType: contentType,
		Body:        []byte(body),
		Header:      h,
		Cookies:     toHTTPCookies(cookies),
		FinalURL:    finalURL,
	}, nil
}

// WarmSession renders the target through a throwaway browser and returns the
// solved session. Scan runners probe their target first and call this only
// when the plain-HTTP answer was a wall; the returned cookies are then handed
// to the scan's HTTP client.
//
// The vendor's solver is probabilistic under rate pressure: a render can come
// back still-walled (observed live: first attempt 429+checkpoint, second
// attempt passes). Retrying is the difference between a scan that sees the
// app and one that spends its budget mapping the vendor's status pages.
func WarmSession(ctx context.Context, target string) (*scraper.BrowserResponse, error) {
	f, err := New()
	if err != nil {
		return nil, err
	}
	const attempts = 3
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		br, ferr := f.Fetch(ctx, target, nil)
		if ferr != nil {
			lastErr = ferr
		} else if !isChallengeDOM(string(br.Body)) {
			return br, nil
		} else {
			lastErr = fmt.Errorf("render %d/%d still returned the checkpoint", attempt, attempts)
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("challenge unsolved")
	}
	return nil, fmt.Errorf("browser could not solve the wall: %w", lastErr)
}

// CookieHeader serializes the response's cookies for the target's host into
// a raw Cookie header (parent-domain cookies included, foreign IdP cookies
// dropped).
func CookieHeader(br *scraper.BrowserResponse, target string) string {
	if br == nil || len(br.Cookies) == 0 {
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	var parts []string
	seen := map[string]bool{}
	for _, c := range br.Cookies {
		if c == nil || c.Name == "" || seen[c.Name] {
			continue
		}
		d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		if d != "" && d != host && !strings.HasSuffix(host, "."+d) {
			continue
		}
		seen[c.Name] = true
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// isChallengeDOM reports whether the rendered DOM still looks like a bot
// checkpoint rather than the app.
func isChallengeDOM(body string) bool {
	if body == "" {
		return true
	}
	b := strings.ToLower(body)
	for _, m := range []string{
		"vercel security checkpoint", "checking your browser",
		"just a moment", "cf-challenge", "attention required",
		"enable javascript and cookies to continue",
	} {
		if strings.Contains(b, m) {
			return true
		}
	}
	return false
}

// voidCommand adapts a protocol command into an action.
func voidCommand[P, R any](cmd cdp.Command[P, R], params P) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		_, err := cdp.Call(ctx, t, cmd, params)
		return chromedp.Void{}, err
	}
}

func allCookies(ctx context.Context) ([]*network.Cookie, error) {
	return chromedp.Run(ctx, func(ctx context.Context, t *chromedp.Target) ([]*network.Cookie, error) {
		res, err := cdp.Call(ctx, t, network.GetCookies, network.GetCookiesParams{})
		if err != nil {
			return nil, err
		}
		return res.Cookies, nil
	})
}

func toHTTPCookies(in []*network.Cookie) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(in))
	for _, c := range in {
		if c == nil || c.Name == "" {
			continue
		}
		hc := &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Path:     c.Path,
			Domain:   c.Domain,
			Secure:   c.Secure,
			HttpOnly: c.HTTPOnly,
		}
		if exp := float64(c.Expires); exp > 0 {
			hc.Expires = time.Unix(int64(exp), 0)
		}
		out = append(out, hc)
	}
	return out
}
