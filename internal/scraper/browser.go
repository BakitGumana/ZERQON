package scraper

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// BrowserResponse is one rendered navigation: the DOM a real browser got,
// plus the cookie jar that got it there. The scraper copies those cookies
// into its HTTP clients so every later bundle/API fetch stays plain HTTP.
type BrowserResponse struct {
	Status      int
	ContentType string
	Body        []byte
	Header      http.Header
	Cookies     []*http.Cookie
	FinalURL    string
}

// BrowserFetcher renders a URL through a real browser. The scraper takes it
// as a seam so the heavy dependency lives in the wiring layer (and tests can
// stub it). Implementations must fail closed when no browser is installed.
type BrowserFetcher interface {
	Fetch(ctx context.Context, rawURL string, headers map[string]string) (*BrowserResponse, error)
}

// fetchPage GETs a URL through the HTTP client and, when the host answers
// with a bot-mitigation interstitial, retries once through the browser.
// Successful browser cookies are shared back so the rest of the run is not
// challenged again.
func (r *Run) fetchPage(rawURL string) (*core.Probe, error) {
	probe, err := r.client.Get(r.ctx, rawURL, r.baseHeaders())
	if err != nil {
		return probe, err
	}
	vendor := detectChallenge(probe.Status, probe.Headers, []byte(probe.Body))
	if vendor == "" {
		r.noteCleanFetch()
		return probe, nil
	}

	if r.browser != nil {
		br, berr := r.browser.Fetch(r.ctx, rawURL, r.baseHeaders())
		if berr == nil && br != nil {
			r.absorbBrowserCookies(rawURL, br)
			if bv := detectChallenge(br.Status, br.Header, br.Body); bv == "" {
				r.noteCleanFetch()
				h := br.Header
				if h == nil {
					h = http.Header{}
				}
				if br.ContentType != "" {
					h.Set("Content-Type", br.ContentType)
				}
				status := br.Status
				if status == 0 {
					status = 200
				}
				return &core.Probe{Status: status, Headers: h, Body: string(br.Body)}, nil
			} else {
				vendor = bv
			}
		}
	}

	r.noteChallenge(vendor, rawURL == r.target)
	if d := retryAfter(probe.Headers); d > 0 && !r.isBlocked() {
		select {
		case <-time.After(d):
		case <-r.ctx.Done():
		}
	}
	return probe, nil
}

// absorbBrowserCookies copies the rendered session into both HTTP clients.
func (r *Run) absorbBrowserCookies(rawURL string, br *BrowserResponse) {
	if len(br.Cookies) == 0 {
		return
	}
	u, err := url.Parse(br.FinalURL)
	if err != nil || u.Host == "" {
		u, err = url.Parse(rawURL)
	}
	if err != nil || u.Host == "" {
		return
	}
	r.client.SetCookies(u, br.Cookies)
	if r.anonClient != nil {
		r.anonClient.SetCookies(u, br.Cookies)
	}
}

func (r *Run) noteCleanFetch() {
	r.mu.Lock()
	r.challengeStreak = 0
	r.mu.Unlock()
}

// noteChallenge records one more challenged response. `decisive` marks the
// target itself: a wall on the entry page means the whole run is blind, so
// there is nothing to wait out - later stages only see vendor noise.
func (r *Run) noteChallenge(vendor string, decisive bool) {
	r.mu.Lock()
	r.challengeStreak++
	n := r.challengeStreak
	r.blockedBy = vendor
	r.mu.Unlock()
	if decisive || n >= maxChallengeStreak {
		r.block(vendor)
	}
}

func (r *Run) isBlocked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stat.Status == "blocked"
}
