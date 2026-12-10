package scraper

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Bot-mitigation interstitials are not login walls and not empty sites: they
// are the host refusing to serve the app to this client at all. Labeling
// them as anything else produces the "pages=1, everything empty" lie that
// made a key hunt look like a clean scan.
//
// The verdict itself lives in core (both the module gateway and the scrape
// chain need it); these are the scraper-local aliases and helpers.
const (
	challengeVercel     = core.ChallengeVercel
	challengeCloudflare = core.ChallengeCloudflare
	challengeGeneric    = core.ChallengeGeneric

	// maxChallengeStreak: three challenged responses in a row with no clean
	// page between them means the client is walled off, not unlucky.
	maxChallengeStreak = 3
)

// detectChallenge names the vendor of a bot-mitigation interstitial, or "".
func detectChallenge(status int, h http.Header, body []byte) string {
	return core.DetectChallenge(status, h, body)
}

// DetectChallenge is the exported form, for callers outside the scraper
// package (the v1 scan runner probes its target before the engine runs).
func DetectChallenge(status int, h http.Header, body []byte) string {
	return core.DetectChallenge(status, h, body)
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
