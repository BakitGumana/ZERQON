package httpclient

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Stealth pools: browser-realistic header noise, search-engine referers,
// and CAPTCHA page markers. Enabled per-scan via the settings flags; the
// --waf-evasion preset turns all of them on together.

// DefaultUA is sent when no explicit UA is configured.
const DefaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

var userAgents = []string{
	DefaultUA,
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0",
}

var referers = []string{
	"https://www.google.com/",
	"https://www.bing.com/",
	"https://duckduckgo.com/",
	"", // direct hit: no referer
}

var acceptLanguages = []string{
	"en-US,en;q=0.9",
	"en-GB,en;q=0.8,en-US;q=0.6",
	"en-US,en;q=0.9,es;q=0.7",
}

var platforms = []string{`"Windows"`, `"macOS"`, `"Linux"`}

var secFetchSites = []string{"none", "same-origin", "cross-site"}

// captchaMarkers are body substrings that reliably indicate an interstitial
// challenge page rather than real content.
var captchaMarkers = []string{
	"recaptcha", "hcaptcha", "cf-challenge", "challenge-platform",
	"turnstile", "captcha-delivery", "checking your browser",
	"attention required", "just a moment",
}

// hasCaptchaMarker reports whether the body looks like a CAPTCHA/WAF
// challenge page.
func hasCaptchaMarker(body string) bool {
	b := strings.ToLower(body)
	for _, m := range captchaMarkers {
		if strings.Contains(b, m) {
			return true
		}
	}
	return false
}

// noiseHeaders builds a per-request set of browser-realistic headers. Some
// are randomly omitted so the profile is not perfectly uniform.
func (c *Client) noiseHeaders() map[string]string {
	n := map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language":           acceptLanguages[c.ri(len(acceptLanguages))],
		"Upgrade-Insecure-Requests": "1",
		"sec-ch-ua":                 `"Chromium";v="131", "Not_A Brand";v="24"`,
		"sec-ch-ua-mobile":          "?0",
		"sec-ch-ua-platform":        platforms[c.ri(len(platforms))],
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            secFetchSites[c.ri(len(secFetchSites))],
		"Sec-Fetch-User":            "?1",
	}
	if c.ri(4) == 0 {
		delete(n, "Sec-Fetch-User")
	}
	if c.ri(5) == 0 {
		delete(n, "sec-ch-ua")
	}
	return n
}

// referer returns a random referer (may be empty = direct hit).
func (c *Client) referer() string {
	return referers[c.ri(len(referers))]
}

// humanPause occasionally waits 2-5s to simulate a person reading the page.
// ctx-aware so cancellation is never blocked by it.
func (c *Client) humanPause(ctx context.Context) {
	if c.ri(100) >= 15 {
		return
	}
	d := time.Duration(2000+c.ri(3000)) * time.Millisecond
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// backoffPause waits 1-3s before a retry after 403/429/503.
func (c *Client) backoffPause(ctx context.Context) {
	d := time.Duration(1000+c.ri(2000)) * time.Millisecond
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// padBody appends a random harmless field to urlencoded bodies so WAF
// content-inspection buffers are exceeded (--pad-requests). Non-urlencoded
// bodies are returned untouched: padding JSON or multipart would break them.
func (c *Client) padBody(method string, body []byte, headers map[string]string) []byte {
	if !c.st.PadRequests || body == nil || method != http.MethodPost {
		return body
	}
	ct := headers["Content-Type"]
	if ct != "" && !strings.Contains(ct, "application/x-www-form-urlencoded") {
		return body
	}
	if ct == "" {
		// form posts from modules set this; raw unknown bodies are left alone
		return body
	}
	const hexdigits = "0123456789abcdef"
	n := 16 + c.ri(48)
	pad := make([]byte, 0, n+9)
	pad = append(pad, '&')
	pad = append(pad, "rmwpad="...)
	for i := 0; i < n; i++ {
		pad = append(pad, hexdigits[c.ri(16)])
	}
	out := make([]byte, 0, len(body)+len(pad))
	out = append(out, body...)
	out = append(out, pad...)
	return out
}
