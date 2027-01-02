// Package browserfetch renders URLs through a real Chrome-family browser.
// It exists for one job: hosts that answer plain HTTP clients with a
// bot-mitigation interstitial (Vercel's challenge, Cloudflare's "just a
// moment"). A real browser solves the challenge and returns the DOM the app
// actually serves.
//
// Sharing the solved cookie with a Go HTTP client does NOT work in general:
// the vendor binds clearance to the answering client's TLS fingerprint, so
// only a real render gets through. Callers that need many pages (the v1
// module gateway) use a persistent Session; one-shot renders (the scrape
// chain's per-page fallback) use Fetcher.
//
// The tool fails closed: without an installed browser it returns an error,
// never a fabricated page.
package browserfetch

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/BakitGumana/zerqon/internal/modules/vuln"
	"github.com/BakitGumana/zerqon/internal/scraper"
)

// Fetcher is a one-shot renderer: every Fetch launches a throwaway headless
// browser and tears it down. That costs ~1s, but it is only ever called after
// the HTTP client was challenged - it must not leave a browser process behind
// between campaigns.
type Fetcher struct {
	execPath string
	timeout  time.Duration
}

// fetcherConcurrency caps simultaneous one-shot browser launches
// PROCESS-WIDE. The v1 ladder runs challenged modules in parallel, and each
// Fetch starts its own browser; without a cap a campaign could launch one
// Edge per module at the same instant. A launch storm is the realistic way a
// first Allocate fails, and a failed first Allocate is what poisons a
// chromedp context (see navigateAndSettle).
const fetcherConcurrency = 2

var fetcherSlots = make(chan struct{}, fetcherConcurrency)

// New discovers an installed Chrome/Edge. It returns an error when none is
// available so the caller can report the wall honestly.
func New() (*Fetcher, error) {
	p, ok := vuln.BrowserPath()
	if !ok {
		return nil, fmt.Errorf("no Chrome/Edge installed - browser fallback unavailable")
	}
	return &Fetcher{execPath: p, timeout: 30 * time.Second}, nil
}

// Fetch navigates to rawURL, waits for the document to settle, and returns
// the rendered DOM plus the browser's cookies.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, headers map[string]string) (*scraper.BrowserResponse, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("browserfetch: empty url")
	}
	select {
	case fetcherSlots <- struct{}{}:
		defer func() { <-fetcherSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Capture Chrome's stdout/stderr so a failed launch on this one-shot path
	// surfaces its cause too, not just the detail-free allocator error (the
	// shared-session path captures it the same way).
	var chromeOut chromeLog
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(f.execPath),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.WSURLReadTimeout(45*time.Second),
		chromedp.CombinedOutput(&chromeOut),
	)
	if vuln.NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	defer allocCancel()
	bctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	runCtx, runCancel := context.WithTimeout(bctx, f.timeout)
	defer runCancel()

	uaStripped := false
	status, finalURL, contentType, body, err := navigateAndSettle(runCtx, rawURL, headers, &uaStripped)
	if err != nil {
		if out := chromeOut.tail(); out != "" {
			return nil, fmt.Errorf("%w; chrome output: %s", err, out)
		}
		return nil, err
	}
	cookies, err := allCookies(runCtx)
	if err != nil {
		return nil, fmt.Errorf("browserfetch cookies: %w", err)
	}
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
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

// Session is a persistent renderer: one headless browser kept alive across
// renders, so the challenge is solved once and every later navigation rides
// the cleared session - fast, and the fingerprint always matches, which is
// exactly what a shared cookie cannot do for a Go HTTP client. RenderPage is
// serialized; the owner must call Close.
type Session struct {
	mu          sync.Mutex
	execPath    string
	profile     string // user-data-dir; "" = throwaway chromedp temp dir
	timeout     time.Duration
	started     bool
	booted      bool
	uaStripped  bool
	viewW       int64 // emulated viewport, CSS pixels
	viewH       int64
	allocCtx    context.Context
	allocCancel context.CancelFunc
	tabCtx      context.Context
	tabCancel   context.CancelFunc
	chromeOut   chromeLog // captured browser stdout/stderr, for boot diagnostics
}

// chromeLog is a bounded, concurrency-safe sink for the browser process's
// combined stdout/stderr. chromedp copies the process output into it from a
// goroutine, so Write must be safe against a concurrent read; we read it when
// boot fails, where chromedp's own error (e.g. "chrome failed to start") is
// empty of detail but Chrome has already printed the reason to stderr.
type chromeLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *chromeLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Soft cap so a chatty browser cannot grow this without bound across a
	// long-lived session.
	if c.buf.Len() < 64<<10 {
		c.buf.Write(p)
	}
	return len(p), nil
}

// tail returns the most recent captured output, trimmed and length-bounded so
// it can be folded into a one-line error.
func (c *chromeLog) tail() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := strings.TrimSpace(c.buf.String())
	const max = 2000
	if len(s) > max {
		s = s[len(s)-max:]
	}
	return s
}

func (c *chromeLog) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Reset()
}

// NewSession prepares a persistent renderer; the browser launches lazily on
// the first RenderPage. profile is a user-data-dir to reuse across boots
// (cookies, logins) - pass "" for a stateless throwaway browser.
func NewSession(profile string) (*Session, error) {
	p, ok := vuln.BrowserPath()
	if !ok {
		return nil, fmt.Errorf("no Chrome/Edge installed - browser fallback unavailable")
	}
	// The profile reaches chrome as a literal --user-data-dir value. A
	// RELATIVE path resolves against the browser process's working directory
	// (not ours): Edge then never claims its DevTools pipe and the boot hangs
	// forever (observed live with the console's relative profile path).
	// Absolutize - and pre-create - so every caller is safe.
	if profile != "" {
		abs, aerr := filepath.Abs(profile)
		if aerr != nil {
			return nil, fmt.Errorf("browserfetch profile: %w", aerr)
		}
		if merr := os.MkdirAll(abs, 0o755); merr != nil {
			return nil, fmt.Errorf("browserfetch profile: %w", merr)
		}
		profile = abs
	}
	return &Session{execPath: p, profile: profile, timeout: 45 * time.Second, viewW: sessionViewportW, viewH: sessionViewportH}, nil
}

// ensureLocked allocates the browser/tab and boots it once. s.mu must be held.
// The browser's lifetime is bound to the context of its FIRST Run call, so
// boot runs on the bare tab context (a per-call timeout here kills the browser
// the moment that call ends - observed live: warm-up render fine, every later
// render "context canceled").
func (s *Session) ensureLocked() error {
	// A crashed browser cancels its contexts for good. Drop them so this call
	// starts a fresh one instead of failing until the console restarts.
	if s.booted && s.tabCtx.Err() != nil {
		s.tabCancel()
		s.allocCancel()
		s.started, s.booted, s.uaStripped = false, false, false
	}
	if !s.started {
		// Fresh launch: clear any captured output from a prior boot so the
		// buffer only holds this attempt's stderr if it fails.
		s.chromeOut.reset()
		opts := append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.ExecPath(s.execPath),
			chromedp.Flag("disable-blink-features", "AutomationControlled"),
			chromedp.Flag("window-size", fmt.Sprintf("%d,%d", sessionViewportW, sessionViewportH)),
			chromedp.WSURLReadTimeout(60*time.Second),
			// Capture Chrome's stdout/stderr: the allocator's own boot error
			// carries no detail, so without this a failed launch is
			// undiagnosable.
			chromedp.CombinedOutput(&s.chromeOut),
		)
		if vuln.NeedsNoSandbox() {
			opts = append(opts, chromedp.Flag("no-sandbox", true))
		}
		// A shared profile persists cookies/logins across boots (the console's
		// shared browser), so the operator does not re-solve logins and 2FA
		// after a restart. chromedp removes only self-created temp dirs; a
		// passed profile survives Close.
		if s.profile != "" {
			opts = append(opts, chromedp.UserDataDir(s.profile))
		}
		// the allocator outlives every call: the browser IS the session
		s.allocCtx, s.allocCancel = chromedp.NewExecAllocator(context.Background(), opts...)
		s.tabCtx, s.tabCancel = chromedp.NewContext(s.allocCtx)
		s.started = true
	}
	if !s.booted {
		if _, berr := chromedp.Run(s.tabCtx, chromedp.Evaluate[int]("1")); berr != nil {
			// Drop the dead allocator so a later call can retry from scratch.
			out := s.chromeOut.tail()
			s.tabCancel()
			s.allocCancel()
			s.started = false
			s.booted = false
			if out != "" {
				return fmt.Errorf("browserfetch boot: %w; chrome output: %s", berr, out)
			}
			return fmt.Errorf("browserfetch boot: %w", berr)
		}
		if _, berr := chromedp.Run(s.tabCtx, chromedp.EmulateViewport(s.viewW, s.viewH)); berr != nil {
			s.tabCancel()
			s.allocCancel()
			s.started = false
			s.booted = false
			return fmt.Errorf("browserfetch viewport: %w", berr)
		}
		s.booted = true
	}
	return nil
}

// Default viewport: a real desktop size. chrome's headless default window is
// tiny (~756x441 content here), which clipped ordinary challenge pages in the
// console's live view and gave the operator no desktop layout to work in.
const (
	sessionViewportW = 1280
	sessionViewportH = 800
)

// SetViewport resizes the page so the console's live view can fill its area
// without bars or stretching. The width never drops below a desktop layout.
// An unbooted browser is not started; it boots at this size.
func (s *Session) SetViewport(w, h int64) error {
	w, h = min(max(w, 1024), 3840), min(max(h, 200), 3840)
	s.mu.Lock()
	defer s.mu.Unlock()
	if w == s.viewW && h == s.viewH {
		return nil
	}
	if s.booted {
		runCtx, cancel := context.WithTimeout(s.tabCtx, s.timeout)
		defer cancel()
		if _, err := chromedp.Run(runCtx, chromedp.EmulateViewport(w, h)); err != nil {
			return fmt.Errorf("browserfetch viewport: %w", err)
		}
	}
	s.viewW, s.viewH = w, h
	return nil
}

// wheelEventParams is a mouse-wheel CDP payload that always serializes both
// delta axes (the generated struct omits zero values).
type wheelEventParams struct {
	Type   input.DispatchMouseEventType `json:"type"`
	X      float64                      `json:"x"`
	Y      float64                      `json:"y"`
	DeltaX float64                      `json:"deltaX"`
	DeltaY float64                      `json:"deltaY"`
}

// Ensure boots the persistent browser (idempotent).
func (s *Session) Ensure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureLocked()
}

// RenderPage navigates the session's tab and returns the settled DOM.
func (s *Session) RenderPage(ctx context.Context, rawURL string) (int, string, []byte, error) {
	if strings.TrimSpace(rawURL) == "" {
		return 0, "", nil, fmt.Errorf("browserfetch: empty url")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return 0, "", nil, err
	}
	// per-call deadline derived from the tab context (safe only after the
	// browser has run once - documented chromedp behavior)
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()

	status, _, contentType, body, err := navigateAndSettle(runCtx, rawURL, nil, &s.uaStripped)
	if err != nil {
		return 0, "", nil, err
	}
	return status, contentType, []byte(body), nil
}

// CaptureScreenshot returns the current viewport PNG and tab URL. It is
// serialized with RenderPage so a screenshot never races a navigation on the
// same tab.
func (s *Session) CaptureScreenshot() ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return nil, "", err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	shot, err := chromedp.Run(runCtx, chromedp.CaptureScreenshot())
	if err != nil {
		return nil, "", fmt.Errorf("browserfetch screenshot: %w", err)
	}
	loc, _ := chromedp.Run(runCtx, chromedp.Location())
	return shot, loc, nil
}

// Click dispatches a left mouse press+release at viewport coordinates.
func (s *Session) Click(x, y float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	cerr := chromedp.Do(runCtx,
		chromedp.MouseEvent(input.DispatchMouseEventTypeMousePressed, x, y, chromedp.ButtonType(input.MouseButtonLeft), chromedp.ClickCount(1)),
		chromedp.MouseEvent(input.DispatchMouseEventTypeMouseReleased, x, y, chromedp.ButtonType(input.MouseButtonLeft), chromedp.ClickCount(1)),
	)
	if cerr != nil {
		return fmt.Errorf("browserfetch click: %w", cerr)
	}
	return nil
}

// MouseDown, MouseMove and MouseUp dispatch raw left-button events so the
// operator can drag inside the live view (sliders, canvas captchas, maps).
// The pair down→up at the same point is a click; with moves between it is a
// drag - CDP needs no extra click semantics from us.
func (s *Session) MouseDown(x, y float64) error {
	return s.mouseButton(input.DispatchMouseEventTypeMousePressed, x, y)
}

func (s *Session) MouseMove(x, y float64) error {
	return s.mouseButton(input.DispatchMouseEventTypeMouseMoved, x, y)
}

func (s *Session) MouseUp(x, y float64) error {
	return s.mouseButton(input.DispatchMouseEventTypeMouseReleased, x, y)
}

func (s *Session) mouseButton(typ input.DispatchMouseEventType, x, y float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	opts := []chromedp.MouseOption{chromedp.ButtonType(input.MouseButtonLeft)}
	if typ == input.DispatchMouseEventTypeMousePressed || typ == input.DispatchMouseEventTypeMouseReleased {
		opts = append(opts, chromedp.ClickCount(1))
	}
	if merr := chromedp.Do(runCtx, chromedp.MouseEvent(typ, x, y, opts...)); merr != nil {
		return fmt.Errorf("browserfetch mouse %s: %w", typ, merr)
	}
	return nil
}

// Scroll dispatches a mouse-wheel event at the viewport center so the
// operator can move the page vertically/horizontally during take-over.
func (s *Session) Scroll(dx, dy float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	x, y := float64(s.viewW)/2, float64(s.viewH)/2
	_, serr := chromedp.Run(runCtx, chromedp.Action[chromedp.Void](func(c context.Context, t *chromedp.Target) (chromedp.Void, error) {
		// A wheel event is silently dropped unless the pointer has a position
		// on the page first (observed live: wheel before any mouse event never
		// reached the document). Park the pointer at the wheel point.
		mm := wheelEventParams{Type: input.DispatchMouseEventTypeMouseMoved, X: x, Y: y}
		if err := t.Call(c, input.DispatchMouseEvent.Method, mm, &cdp.Empty{}); err != nil {
			return chromedp.Void{}, fmt.Errorf("browserfetch scroll (move): %w", err)
		}
		// The generated params struct tags deltaX/deltaY omitempty, which
		// drops an axis that is zero - CDP rejects a mouseWheel event unless
		// BOTH fields are present, so call the method with explicit JSON.
		err := t.Call(c, input.DispatchMouseEvent.Method, wheelEventParams{
			Type:   input.DispatchMouseEventTypeMouseWheel,
			X:      x,
			Y:      y,
			DeltaX: dx,
			DeltaY: dy,
		}, &cdp.Empty{})
		return chromedp.Void{}, err
	}))
	if serr != nil {
		return fmt.Errorf("browserfetch scroll: %w", serr)
	}
	return nil
}

// InsertText inserts literal text into the focused element.
func (s *Session) InsertText(text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	_, terr := chromedp.Run(runCtx, chromedp.Action[chromedp.Void](func(c context.Context, t *chromedp.Target) (chromedp.Void, error) {
		_, err := cdp.Call(c, t, input.InsertText, input.InsertTextParams{Text: text})
		return chromedp.Void{}, err
	}))
	if terr != nil {
		return fmt.Errorf("browserfetch type: %w", terr)
	}
	return nil
}

// PressKey sends a special key (Enter, Tab, Escape…).
func (s *Session) PressKey(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	if _, kerr := chromedp.Run(runCtx, chromedp.KeyEvent(key)); kerr != nil {
		return fmt.Errorf("browserfetch key %q: %w", key, kerr)
	}
	return nil
}

// Close tears the browser down. Safe to call more than once.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		return
	}
	s.tabCancel()
	s.allocCancel()
	s.started = false
	s.booted = false
	s.tabCtx = nil
	s.allocCtx = nil
}

// WithTab runs fn with the session's tab context while holding the session
// lock, so direct CDP actions (the browser tool's eval/click/fill) are
// serialized with RenderPage, CaptureScreenshot and every operator action.
//
// chromedp contexts are NOT safe for concurrent use: two goroutines calling
// Run on the same tab context both observe c.Browser == nil, both Allocate,
// and the losing allocator's exit goroutine panics with "close of closed
// channel" (allocate.go:361) inside chromedp's own goroutine - unrecoverable,
// and it kills the whole console. Observed live: the console's live-view
// screenshot poll (every 1.5s) raced the campaign's browser tool the moment
// an autonomous run started.
//
// The context handed to fn is derived from the tab's lifetime context with
// the session timeout; fn must not call back into the session.
func (s *Session) WithTab(ctx context.Context, fn func(context.Context) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(); err != nil {
		return err
	}
	runCtx, runCancel := context.WithTimeout(s.tabCtx, s.timeout)
	defer runCancel()
	if ctx != nil {
		stop := context.AfterFunc(ctx, runCancel)
		defer stop()
	}
	return fn(runCtx)
}

// navigateAndSettle drives one navigation on the given tab context: UA tell
// stripped once, optional extra headers, then navigate and poll until the
// DOM stops looking like a checkpoint (the challenge runs its proof-of-work
// and reloads itself; the SPA hydrates after that).
func navigateAndSettle(runCtx context.Context, rawURL string, headers map[string]string, uaStripped *bool) (status int, finalURL, contentType, body string, err error) {
	// Headless UA is a bot tell: Vercel hands HeadlessChrome the checkpoint.
	// Report the same browser minus the "Headless" token - once per session.
	//
	// This is the FIRST chromedp call on a freshly created context, so an
	// error here may be a failed Allocate. chromedp v0.23 leaves that context
	// POISONED: the allocator consumed the context's allocation token and
	// spawned its process-exit goroutine before failing, so ANY later Run on
	// the same context re-allocates and the second exit goroutine panics with
	// "close of closed channel" (allocate.go:361) inside chromedp's own
	// goroutine - unrecoverable and fatal to the whole console. A failed first
	// call must therefore abort this context, never be ignored and retried.
	if uaStripped != nil && !*uaStripped {
		ua, uerr := chromedp.Run(runCtx, chromedp.Evaluate[string]("navigator.userAgent"))
		if uerr != nil {
			return 0, "", "", "", fmt.Errorf("browserfetch user-agent: %w", uerr)
		}
		if ua != "" {
			if realUA := strings.ReplaceAll(ua, "Headless", ""); realUA != ua {
				if derr := chromedp.Do(runCtx, voidCommand(emulation.SetUserAgentOverride,
					emulation.SetUserAgentOverrideParams{UserAgent: realUA})); derr != nil {
					return 0, "", "", "", fmt.Errorf("browserfetch user-agent override: %w", derr)
				}
			}
		}
		*uaStripped = true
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
			return 0, "", "", "", fmt.Errorf("browserfetch headers: %w", err)
		}
	}

	// NavigateResponse waits for the load event and reports the document's
	// HTTP status - the caller needs it to tell a wall from real content.
	resp, err := chromedp.Run(runCtx, chromedp.NavigateResponse(rawURL))
	if err != nil {
		return 0, "", "", "", fmt.Errorf("browserfetch navigate: %w", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		body, _ = chromedp.Run(runCtx, chromedp.Evaluate[string](`document.documentElement ? document.documentElement.outerHTML : ""`))
		if !isChallengeDOM(body) || time.Now().After(deadline) {
			break
		}
		if serr := chromedp.Do(runCtx, chromedp.Sleep(750*time.Millisecond)); serr != nil {
			break
		}
	}

	finalURL, err = chromedp.Run(runCtx, chromedp.Location())
	if err != nil {
		finalURL = rawURL
	}
	contentType, _ = chromedp.Run(runCtx, chromedp.Evaluate[string](`document.contentType || "text/html"`))

	status = 200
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
	return status, finalURL, contentType, body, nil
}

// WarmSession renders the target through a throwaway browser and returns the
// solved session. Kept for callers that only need a one-shot render; scan
// runners should prefer a Session (the clearance lives in the browser).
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
