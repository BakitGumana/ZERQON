package browserauth

// Live browser tests: these open a REAL headed browser window and are
// therefore opt-in. Run with ZERQON_LIVE_BROWSER=1 go test ./internal/browserauth -run Live -v
//
// They cover the path the unit tests cannot: Chrome launch, navigation,
// cookie sampling while the page runs, harvest on Finish, and the
// honest-failure path when a site keeps its session outside cookies
// (localStorage / IndexedDB, common with Google sign-in SPAs).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
)

func liveOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("ZERQON_LIVE_BROWSER") == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the headed-browser capture tests")
	}
}

// oauthSite mimics the redirect dance of "Sign in with Google": the login
// page bounces to a callback which sets the app's session cookie, then to
// the signed-in page. The IdP itself sets a cookie on a different domain,
// which FilterCookies must not carry.
func oauthSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/callback?code=test-code", http.StatusFound)
	})
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "oauth-test", Path: "/", HttpOnly: true})
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark", Path: "/"})
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "oauth-test" {
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<h1>signed in</h1>"))
	})
	return httptest.NewServer(mux)
}

func TestLiveCaptureHarvestsOAuthSession(t *testing.T) {
	liveOnly(t)
	srv := oauthSite(t)
	defer srv.Close()

	m := NewManager()
	st, err := m.Start(srv.URL+"/", srv.URL+"/login")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if st.Status != "open" {
		t.Fatalf("status %q, want open", st.Status)
	}
	defer m.Abort()

	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if m.Status().CookieCount >= 2 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if got := m.Status().CookieCount; got < 2 {
		t.Fatalf("captured %d cookies, want at least 2", got)
	}

	res, st, err := m.Finish()
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if st.Status != "finished" {
		t.Errorf("finish status %q", st.Status)
	}
	if !strings.Contains(res.CookieHeader, "sid=oauth-test") {
		t.Errorf("cookie header %q missing sid", res.CookieHeader)
	}
	if !strings.Contains(res.CookieHeader, "theme=dark") {
		t.Errorf("cookie header %q missing theme", res.CookieHeader)
	}
	if res.UA == "" || !strings.Contains(res.UA, "Mozilla") {
		t.Errorf("user agent %q not captured", res.UA)
	}
	if res.Host != "127.0.0.1" {
		t.Errorf("host %q, want 127.0.0.1", res.Host)
	}

	// the harvested header must actually authenticate against the site
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/dashboard", nil)
	req.Header.Set("Cookie", res.CookieHeader)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("authenticated request: %d, want 200", resp.StatusCode)
	}
}

func TestLiveCaptureNoCookiesFailsLoudly(t *testing.T) {
	liveOnly(t)
	// a Google-sign-in SPA that keeps the token in localStorage: no cookie
	// is ever set, so the capture has nothing a scan could replay.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<script>localStorage.setItem("id_token","fake-google-token")</script>signed in`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := NewManager()
	if _, err := m.Start(srv.URL+"/", ""); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer m.Abort()
	time.Sleep(4 * time.Second)

	if _, _, err := m.Finish(); err == nil {
		t.Fatal("finish with zero cookies must fail: a localStorage session cannot be replayed and silently setting an empty cookie header would run the scan unauthenticated")
	}
}

// TestLiveCaptureBrowserIsNotFlaggedAsAutomated guards the launch flags:
// chromedp's defaults add --enable-automation, which sets
// navigator.webdriver=true, and Google's sign-in answers that browser with
// "This browser or app may not be secure" before a password can be typed.
// The local page mimics Google's check — it only issues a session cookie
// when the browser does NOT look automated — so a pass proves the window a
// Google login happens in is the same window the harvest reads.
func TestLiveCaptureBrowserIsNotFlaggedAsAutomated(t *testing.T) {
	liveOnly(t)
	execPath, ok := vuln.BrowserPath()
	if !ok {
		t.Skip("no Chrome/Edge installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<script>
			if (!navigator.webdriver) document.cookie = "sid=human; path=/";
			document.title = navigator.webdriver ? "blocked" : "welcome";
		</script><h1>login</h1>`))
	}))
	defer srv.Close()

	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), allocatorOptions(execPath)...)
	defer allocCancel()
	ctx, ctxCancel := chromedp.NewContext(allocCtx)
	defer ctxCancel()
	ctx, timeout := context.WithTimeout(ctx, 30*time.Second)
	defer timeout()

	if _, err := chromedp.Run(ctx, chromedp.Navigate(srv.URL)); err != nil {
		t.Fatalf("browser did not start: %v", err)
	}
	title, err := chromedp.Run(ctx, chromedp.Evaluate[string]("document.title"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if title != "welcome" {
		t.Fatalf("page reports the browser as automated (title %q): navigator.webdriver must be false or Google sign-in refuses the window", title)
	}
	cookie, err := chromedp.Run(ctx, chromedp.Evaluate[string]("document.cookie"))
	if err != nil || !strings.Contains(cookie, "sid=human") {
		t.Fatalf("webdriver-gated session cookie missing (cookie %q, err %v): automation markers still present", cookie, err)
	}
}

// TestLiveGoogleSignInPageAcceptsTheBrowser is the real-world probe behind
// the marker test: it opens the ACTUAL accounts.google.com sign-in page in
// the capture-style browser and checks Google serves the normal identifier
// form instead of "This browser or app may not be secure". Network-bound,
// so it is double-gated: ZERQON_LIVE_BROWSER and ZERQON_LIVE_GOOGLE.
func TestLiveGoogleSignInPageAcceptsTheBrowser(t *testing.T) {
	liveOnly(t)
	if os.Getenv("ZERQON_LIVE_GOOGLE") == "" {
		t.Skip("set ZERQON_LIVE_GOOGLE=1 to load the real accounts.google.com sign-in page")
	}
	execPath, ok := vuln.BrowserPath()
	if !ok {
		t.Skip("no Chrome/Edge installed")
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), allocatorOptions(execPath)...)
	defer allocCancel()
	ctx, ctxCancel := chromedp.NewContext(allocCtx)
	defer ctxCancel()
	ctx, timeout := context.WithTimeout(ctx, 45*time.Second)
	defer timeout()

	if _, err := chromedp.Run(ctx, chromedp.Navigate("https://accounts.google.com/")); err != nil {
		t.Fatalf("google page did not load: %v", err)
	}
	var webdriver bool
	var body string
	webdriver, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("navigator.webdriver"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if webdriver {
		t.Fatal("navigator.webdriver is true on the real Google page")
	}
	body, err = chromedp.Run(ctx, chromedp.Evaluate[string]("document.body ? document.body.innerText.slice(0, 400) : \"\""))
	if err != nil {
		t.Fatalf("read page: %v", err)
	}
	if strings.Contains(body, "may not be secure") || strings.Contains(body, "Couldn't sign you in") {
		t.Fatalf("google blocked the capture browser: %q", strings.TrimSpace(body))
	}
	if !strings.Contains(body, "Sign in") && !strings.Contains(body, "Email") {
		t.Fatalf("unexpected sign-in page content: %q", strings.TrimSpace(body))
	}
}
