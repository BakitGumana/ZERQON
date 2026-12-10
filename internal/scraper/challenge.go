package scraper

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Bot-mitigation interstitials are not login walls and not empty sites: they
// are the host refusing to serve the app to this client at all. Labeling
// them as anything else produces the "pages=1, everything empty" lie that
// made a key hunt look like a clean scan.
const (
	challengeVercel     = "vercel"
	challengeCloudflare = "cloudflare"
	challengeGeneric    = "generic"

	// maxChallengeStreak: three challenged responses in a row with no clean
	// page between them means the client is walled off, not unlucky.
	maxChallengeStreak = 3
)

// challengeBodyMarkers are the phrases reliable enough to identify an
// interstitial from the body alone (the status may even be 200 when the
// vendor serves the checkpoint as a page).
var challengeBodyMarkers = []struct {
	vendor  string
	markers []string
}{
	{challengeVercel, []string{
		"vercel security checkpoint",
		"we're verifying your browser",
		"verifying your browser",
		"vercel-challenge-token",
	}},
	{challengeCloudflare, []string{
		"just a moment",
		"cf-challenge",
		"challenge-platform",
		"attention required",
		"checking your browser",
		"enable javascript and cookies to continue",
	}},
	{challengeGeneric, []string{
		"captcha-delivery",
		"are you a robot",
		"complete the captcha",
	}},
}

// detectChallenge names the vendor of a bot-mitigation interstitial, or ""
// when the response is real content. Header evidence wins; body markers are
// the fallback for vendors that return the checkpoint with 200.
func detectChallenge(status int, h http.Header, body []byte) string {
	if h != nil {
		if v := strings.ToLower(strings.TrimSpace(h.Get("X-Vercel-Mitigated"))); v != "" && v != "none" {
			return challengeVercel
		}
		if h.Get("X-Vercel-Challenge-Token") != "" {
			return challengeVercel
		}
		if v := strings.ToLower(strings.TrimSpace(h.Get("Cf-Mitigated"))); v == "challenge" || v == "deny" {
			return challengeCloudflare
		}
	}
	// body markers are only meaningful for HTML-ish error/interstitial
	// responses; a JSON API error quoting "just a moment" is not a wall.
	if status != 0 && status != 200 && status != 403 && status != 429 && status != 503 {
		return ""
	}
	b := strings.ToLower(string(body))
	if len(b) > 512*1024 {
		b = b[:512*1024]
	}
	for _, v := range challengeBodyMarkers {
		for _, m := range v.markers {
			if strings.Contains(b, m) {
				return v.vendor
			}
		}
	}
	return ""
}

// DetectChallenge is the exported form of detectChallenge, for callers
// outside the scraper package (the v1 scan runner probes its target before
// the engine runs and needs the same verdict).
func DetectChallenge(status int, h http.Header, body []byte) string {
	return detectChallenge(status, h, body)
}

// retryAfter reads Retry-After (seconds or HTTP date). Capped so a hostile
// header cannot stall the run; zero means "no instruction".
func retryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n <= 0 {
			return 0
		}
		if n > 15 {
			n = 15
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0
		}
		if d > 15*time.Second {
			d = 15 * time.Second
		}
		return d
	}
	return 0
}
