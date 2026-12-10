package core

// Bot-mitigation interstitial detection, shared by the v1 module gateway
// (FetchScoped) and the scrape chain. It lives in core because both layers
// need the same verdict and scraper cannot be imported without a cycle.
//
// Interstitials are not login walls and not empty sites: they are the host
// refusing to serve the app to this client at all. And the clearance they
// offer is bound to the answering client's fingerprint — a solved cookie does
// NOT unblock a different HTTP stack — so callers must render through a real
// browser rather than trade cookies.

import (
	"net/http"
	"strings"
)

const (
	ChallengeVercel     = "vercel"
	ChallengeCloudflare = "cloudflare"
	ChallengeGeneric    = "generic"
)

// challengeBodyMarkers are the phrases reliable enough to identify an
// interstitial from the body alone (the status may even be 200 when the
// vendor serves the checkpoint as a page).
var challengeBodyMarkers = []struct {
	vendor  string
	markers []string
}{
	{ChallengeVercel, []string{
		"vercel security checkpoint",
		"we're verifying your browser",
		"verifying your browser",
		"vercel-challenge-token",
	}},
	{ChallengeCloudflare, []string{
		"just a moment",
		"cf-challenge",
		"challenge-platform",
		"attention required",
		"checking your browser",
		"enable javascript and cookies to continue",
	}},
	{ChallengeGeneric, []string{
		"captcha-delivery",
		"are you a robot",
		"complete the captcha",
	}},
}

// DetectChallenge names the vendor of a bot-mitigation interstitial, or ""
// when the response is real content. Header evidence wins; body markers are
// the fallback for vendors that return the checkpoint with 200.
func DetectChallenge(status int, h http.Header, body []byte) string {
	if h != nil {
		if v := strings.ToLower(strings.TrimSpace(h.Get("X-Vercel-Mitigated"))); v != "" && v != "none" {
			return ChallengeVercel
		}
		if h.Get("X-Vercel-Challenge-Token") != "" {
			return ChallengeVercel
		}
		if v := strings.ToLower(strings.TrimSpace(h.Get("Cf-Mitigated"))); v == "challenge" || v == "deny" {
			return ChallengeCloudflare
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
