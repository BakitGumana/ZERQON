package scraper

// The bot-mitigation regression: a Vercel challenge page used to be
// classified as a login wall, the run reported "pages=1, everything empty",
// and the campaign's key hunt was blind. These tests pin the honest labels,
// the blocked terminal state, and the browser fallback that unblocks the
// scrape.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestDetectChallengeHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("X-Vercel-Mitigated", "challenge")
	if v := detectChallenge(403, h, nil); v != challengeVercel {
		t.Fatalf("vercel header: %q", v)
	}
	h = http.Header{}
	h.Set("X-Vercel-Challenge-Token", "tok")
	if v := detectChallenge(429, h, nil); v != challengeVercel {
		t.Fatalf("vercel token: %q", v)
	}
	h = http.Header{}
	h.Set("Cf-Mitigated", "challenge")
	if v := detectChallenge(403, h, nil); v != challengeCloudflare {
		t.Fatalf("cloudflare header: %q", v)
	}
}

func TestDetectChallengeBody(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"<html><body>Vercel Security Checkpoint</body></html>", challengeVercel},
		{"<html><body>Just a moment...</body></html>", challengeCloudflare},
		{"<html><body>please complete the captcha</body></html>", challengeGeneric},
	}
	for _, tc := range cases {
		if v := detectChallenge(403, nil, []byte(tc.body)); v != tc.want {
			t.Fatalf("%q: %q, want %q", tc.body, v, tc.want)
		}
	}
	// real content never reads as a wall
	if v := detectChallenge(200, nil, []byte("<html><body><h1>Pricing</h1><p>Long real page content.</p></body></html>")); v != "" {
		t.Fatalf("real page flagged as %q", v)
	}
}

func TestClassifyChallengeNotLogin(t *testing.T) {
	// a 403 that carries the challenge phrase is a wall, not a login page
	body := []byte("<html><body>Vercel Security Checkpoint</body></html>")
	if k := classifyPage(403, "text/html", body, &Page{}); k != kindChallenge {
		t.Fatalf("kind %q, want challenge", k)
	}
	// a plain 403 (real app behavior: a protected route) stays a login page
	if k := classifyPage(403, "text/html", []byte("<html><body>forbidden</body></html>"), &Page{}); k != kindLogin {
		t.Fatalf("kind %q, want login", k)
	}
}

func TestRetryAfterCap(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", "30")
	if d := retryAfter(h); d > 15*time.Second {
		t.Fatalf("cap missing: %v", d)
	}
	h.Set("Retry-After", "2")
	if d := retryAfter(h); d != 2*time.Second {
		t.Fatalf("seconds parse: %v", d)
	}
	if d := retryAfter(http.Header{}); d != 0 {
		t.Fatalf("empty header: %v", d)
	}
}

// challengeSite is a host that only serves its app to a browser that solved
// the challenge: plain HTTP always gets the interstitial, and the bundle is
// only readable with the solved cookie.
func challengeSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	// Assembled at runtime so secret scanners do not match this source.
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Vercel-Mitigated", "challenge")
		w.WriteHeader(403)
		fmt.Fprint(w, "<html><body>Vercel Security Checkpoint</body></html>")
	})
	mux.HandleFunc("/config.js", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("_vcrcs"); err != nil || c.Value != "solved" {
			w.Header().Set("X-Vercel-Mitigated", "challenge")
			w.WriteHeader(403)
			fmt.Fprint(w, "<html><body>Vercel Security Checkpoint</body></html>")
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `const cfg={apiKey:"%s"};`, secret)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func boolPtr(b bool) *bool { return &b }

func TestScrapeStopsAfterChallenges(t *testing.T) {
	srv := challengeSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "challenge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	opts := Options{MaxPages: 5, DictProbes: 10, ProbeAPIs: false, Harvest: boolPtr(false), DumpAPIs: boolPtr(false)}
	stt, err := RunOnce(context.Background(), st, srv.URL+"/", "default", "", opts, &ScrapeSettings{Rate: 500, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if stt.Status != "blocked" {
		t.Fatalf("status %q, want blocked", stt.Status)
	}
	if stt.Blocked != challengeVercel {
		t.Fatalf("blocked %q, want %q", stt.Blocked, challengeVercel)
	}
	if stt.StopWhy != "bot-mitigation (vercel)" {
		t.Fatalf("stop_why %q", stt.StopWhy)
	}
}

// solvedBrowser is the stub: one navigation, then the cookies a real browser
// would hold after the challenge.
type solvedBrowser struct{}

func (solvedBrowser) Fetch(ctx context.Context, rawURL string, headers map[string]string) (*BrowserResponse, error) {
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	return &BrowserResponse{
		Status:      200,
		ContentType: "text/html",
		Header:      h,
		FinalURL:    rawURL,
		Body: []byte(`<!doctype html><html><head><title>Sign in</title>` +
			`<script src="/config.js"></script></head><body><div id="app">Welcome back</div></body></html>`),
		Cookies: []*http.Cookie{{Name: "_vcrcs", Value: "solved"}},
	}, nil
}

func TestBrowserFallbackUnblocksScrape(t *testing.T) {
	srv := challengeSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "challenge-browser.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	opts := Options{
		MaxPages: 5, DictProbes: 10, ProbeAPIs: false,
		Harvest: boolPtr(false), DumpAPIs: boolPtr(false),
		Browser: solvedBrowser{},
	}
	// findings reference scans(id): the campaign row must exist first
	if err := st.CreateScan(&core.ScanResult{ID: "scan-challenge-test", Target: srv.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	stt, err := RunOnce(context.Background(), st, srv.URL+"/auth/login", "default", "scan-challenge-test", opts, &ScrapeSettings{Rate: 500, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if stt.Status == "blocked" {
		t.Fatalf("browser should unblock the scrape, got blocked=%q", stt.Blocked)
	}
	if stt.PagesDone < 1 {
		t.Fatalf("pages %d, want at least the rendered target", stt.PagesDone)
	}
	// the bundle was fetched with the solved cookie and the secret surfaced
	if stt.BundlesDone < 1 {
		t.Fatalf("bundles %d, want the config bundle", stt.BundlesDone)
	}
	items, err := st.ListScrapeItems(stt.ScrapeID, "bundle")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 {
		t.Fatal("no bundle item persisted")
	}
	if !strings.Contains(items[0].Data, `"kind":"AWS access key id"`) {
		t.Fatalf("bundle record missing the secret note: %.200s", items[0].Data)
	}
	finds, err := st.ListFindings("scan-challenge-test")
	if err != nil {
		t.Fatal(err)
	}
	var secretFound bool
	for _, f := range finds {
		if f.Module == "scraper_secret" && strings.Contains(f.Description, "AKIA*") {
			secretFound = true
		}
	}
	if !secretFound {
		t.Fatalf("scraper_secret finding not raised (findings=%d)", len(finds))
	}
}
