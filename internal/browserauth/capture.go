// Package browserauth implements browser-assisted session capture:
// for sites whose only login is a third-party identity provider (Google
// sign-in, SSO, OAuth), the scanner does NOT automate the provider -
// that breaks against bot detection, 2FA and device checks, and it is
// out of scope by contract. Instead it opens a REAL, visible browser
// window at the login page, the operator completes the login themselves,
// and the console harvests the resulting session cookies over the
// DevTools Protocol. A real browser also clears Cloudflare/JS login
// challenges for free.
package browserauth

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
)

// enableNetworkAction switches on the Network domain so the login window's
// exchanges reach the recorder.
func enableNetworkAction() chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, _ *chromedp.Target) (chromedp.Void, error) {
		_, err := chromedp.Call(ctx, network.Enable, network.EnableParams{})
		return chromedp.Void{}, err
	}
}

// pollEvery is how often the open browser's cookies are sampled while
// the operator logs in - the console shows a live cookie count.
const pollEvery = 2 * time.Second

// Manager holds the console's single active capture (one browser window
// at a time; starting a new capture aborts the previous one).
type Manager struct {
	mu     sync.Mutex
	active *capture
}

// Status is a safe snapshot of the active capture for the console.
type Status struct {
	Status      string `json:"status"` // none | open | finished | aborted
	TargetHost  string `json:"target_host,omitempty"`
	LoginURL    string `json:"login_url,omitempty"`
	CookieCount int    `json:"cookie_count"`
	UA          string `json:"user_agent,omitempty"`
}

// Result is what a finished capture yields: the header to paste, the
// browser's User-Agent (OAuth sessions are often UA-bound, so the scan
// should send the SAME one), and the per-cookie detail.
type Result struct {
	CookieHeader string   `json:"cookie_header"`
	UA           string   `json:"user_agent"`
	Host         string   `json:"host"`
	CookieNames  []string `json:"cookie_names"`
}

type capture struct {
	ctx        context.Context
	cancel     context.CancelFunc
	teardown   func()
	targetHost string
	loginURL   string

	// cdpMu serializes every Action/Run/Listen/Call on the capture's single
	// chromedp context. chromedp contexts are not safe for concurrent use:
	// two goroutines entering Allocate together (or a retry after a failed
	// Allocate) make the second exit goroutine panic with "close of closed
	// channel" in chromedp's own goroutine, killing the console.
	cdpMu sync.Mutex

	mu          sync.Mutex
	status      string
	cookieCount int
	ua          string
	lastHeader  string
	lastNames   []string
}

// NewManager builds the capture manager.
func NewManager() *Manager { return &Manager{} }

// allocatorOptions is the Chrome launch configuration for the login window.
//
// It is deliberately NOT chromedp's default: the defaults add
// --enable-automation, which sets navigator.webdriver=true, and Google's
// sign-in flow answers such a browser with "This browser or app may not be
// secure" before the operator can type a password. VisibleWindow removes
// --headless, --enable-automation, --hide-scrollbars, --mute-audio and
// --disable-extensions, and starts the window maximized. The
// AutomationControlled opt-out is belt and braces for launchers that re-add
// the switch.
func allocatorOptions(execPath string) []chromedp.ExecAllocatorOption {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.VisibleWindow,
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		// a throwaway profile: nothing the operator does in this window
		// touches their real browser profile
		chromedp.UserDataDir(tempProfileDir()),
		chromedp.WSURLReadTimeout(45*time.Second),
	)
	if vuln.NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	return opts
}

// Start opens a visible browser window at the login page and begins
// sampling cookies scoped to the target's host.
func (m *Manager) Start(target, loginURL string) (Status, error) {
	return m.StartWithSink(target, loginURL, nil)
}

// StartWithSink is Start with a network recorder: while the operator logs
// in, every exchange for the target's host lands in the traffic store
// through sink, attributed to taskID.
func (m *Manager) StartWithSink(target, loginURL string, sink TrafficSink) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.status == "open" {
		m.active.abortLocked()
	}
	execPath, ok := vuln.BrowserPath()
	if !ok {
		return Status{}, fmt.Errorf("no Chrome/Edge installed - browser login needs a real browser window")
	}
	if loginURL == "" {
		loginURL = target
	}
	host, err := hostOf(target)
	if err != nil {
		return Status{}, fmt.Errorf("bad target: %w", err)
	}

	c := &capture{targetHost: host, loginURL: loginURL, status: "open"}
	opts := allocatorOptions(execPath)
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	ctx, ctxCancel := chromedp.NewContext(allocCtx)
	c.ctx = ctx
	c.cancel = ctxCancel
	c.teardown = func() {
		done := make(chan struct{})
		go func() { defer close(done); ctxCancel(); allocCancel() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}

	// Boot the browser synchronously with ONE call before any goroutine can
	// touch the context. A failed first Allocate poisons a chromedp context
	// (see capture.cdpMu); aborting here means no later call can retry it.
	if _, berr := chromedp.Run(ctx, chromedp.Evaluate[int]("1")); berr != nil {
		c.teardown()
		return Status{}, fmt.Errorf("browser window failed: %w", berr)
	}

	// Network recording rides the login window: register the listener and
	// enable the domain before navigation so the login POST and its
	// redirects are all captured. Listen runs on the already-booted context
	// (no allocation) and is registered synchronously before navigation.
	steps := []chromedp.Action[chromedp.Void]{chromedp.Navigate(loginURL)}
	if sink != nil {
		steps = append([]chromedp.Action[chromedp.Void]{enableNetworkAction()}, steps...)
		collector := newNetCollector(host, sink)
		// body fetches also call CDP; serialize them with navigation/polls.
		fetchBody := collector.fetchBodyCDP
		collector.fetchBody = func(fctx context.Context, id network.RequestID) []byte {
			c.cdpMu.Lock()
			defer c.cdpMu.Unlock()
			return fetchBody(fctx, id)
		}
		bodies := make(chan network.RequestID, 256)
		if lerr := chromedp.Listen(ctx, func(ev any) {
			if id, ok := collector.handleEvent(ev); ok {
				select {
				case bodies <- id:
				default: // a flooded buffer drops the body, not the record
				}
			}
		}); lerr != nil {
			c.teardown()
			return Status{}, fmt.Errorf("browser window listener failed: %w", lerr)
		}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case id := <-bodies:
					collector.emitWithBody(ctx, id)
				}
			}
		}()
	}

	// navigate to the login page (headed window appears on the operator's screen)
	c.cdpMu.Lock()
	nerr := chromedp.Do(ctx, steps...)
	c.cdpMu.Unlock()
	if nerr != nil {
		c.teardown()
		return Status{}, fmt.Errorf("browser window failed: %w", nerr)
	}

	// poller: sample cookies + UA while the operator works
	go func() {
		ticker := time.NewTicker(pollEvery)
		defer ticker.Stop()
		for {
			select {
			case <-c.ctx.Done():
				return
			case <-ticker.C:
				c.cdpMu.Lock()
				ua, uerr := chromedp.Run(c.ctx, chromedp.Evaluate[string]("navigator.userAgent"))
				cookies, cerr := currentCookies(c.ctx)
				c.cdpMu.Unlock()
				if uerr == nil && ua != "" {
					c.mu.Lock()
					c.ua = ua
					c.mu.Unlock()
				}
				if cerr != nil {
					continue
				}
				mine := FilterCookies(cookies, c.targetHost)
				c.mu.Lock()
				c.cookieCount = len(mine)
				c.mu.Unlock()
			}
		}
	}()

	m.active = c
	return m.SnapshotLocked(), nil
}

// SnapshotLocked returns the active capture's status (caller holds m.mu).
func (m *Manager) SnapshotLocked() Status {
	c := m.active
	if c == nil {
		return Status{Status: "none"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return Status{Status: c.status, TargetHost: c.targetHost, LoginURL: c.loginURL, CookieCount: c.cookieCount, UA: c.ua}
}

// Status returns the current capture status.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.SnapshotLocked()
}

// Finish stops sampling, harvests the final cookies scoped to the target,
// closes the browser window, and returns the session header + UA.
//
// It fails loudly - with the window left open - when the browser holds no
// cookies for the target: silently handing back an empty cookie header
// would run the whole scan unauthenticated, and many Google-sign-in SPAs
// keep their session in localStorage instead, which a scan cannot replay.
func (m *Manager) Finish() (Result, Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.active
	if c == nil || c.status != "open" {
		return Result{}, m.SnapshotLocked(), fmt.Errorf("no open capture to finish")
	}
	c.cdpMu.Lock()
	cookies, err := currentCookies(c.ctx)
	c.cdpMu.Unlock()
	if err != nil {
		return Result{}, m.SnapshotLocked(), fmt.Errorf("could not read the browser's cookies: %w", err)
	}
	mine := FilterCookies(cookies, c.targetHost)
	if len(mine) == 0 {
		return Result{}, m.SnapshotLocked(), fmt.Errorf(
			"no cookies for %s yet - complete the login in the browser window, then click Use again (a site that keeps its session in localStorage instead of cookies cannot be captured this way)", c.targetHost)
	}
	res := Result{
		CookieHeader: headerOf(mine),
		UA:           c.uaLocked(),
		Host:         c.targetHost,
		CookieNames:  namesOf(mine),
	}
	c.mu.Lock()
	c.status = "finished"
	c.cookieCount = len(mine)
	c.lastHeader = res.CookieHeader
	c.lastNames = res.CookieNames
	c.mu.Unlock()
	c.teardown()
	m.active = nil
	return res, Status{Status: "finished", TargetHost: res.Host, CookieCount: len(mine), UA: res.UA}, nil
}

// Abort closes the browser window and discards the capture.
func (m *Manager) Abort() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && m.active.status == "open" {
		m.active.abortLocked()
		m.active = nil
	}
	return Status{Status: "none"}
}

func (c *capture) abortLocked() {
	c.mu.Lock()
	c.status = "aborted"
	c.mu.Unlock()
	c.teardown()
}

func (c *capture) uaLocked() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ua
}

// currentCookies reads every cookie the browser currently holds.
func currentCookies(ctx context.Context) ([]*network.Cookie, error) {
	return chromedp.Run(ctx, chromedp.Action[[]*network.Cookie](
		func(ctx context.Context, t *chromedp.Target) ([]*network.Cookie, error) {
			res, err := cdp.Call(ctx, t, network.GetCookies, network.GetCookiesParams{})
			if err != nil {
				return nil, err
			}
			return res.Cookies, nil
		}))
}

// FilterCookies keeps the cookies a scan against host would send: exact
// host matches plus parent-domain cookies (".example.com" applies to
// app.example.com). Everything else - including the IdP's own cookies -
// is dropped: the scan never carries identity-provider state.
func FilterCookies(all []*network.Cookie, host string) []*network.Cookie {
	host = strings.ToLower(host)
	var out []*network.Cookie
	for _, c := range all {
		d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		if d == "" {
			continue
		}
		if d == host || strings.HasSuffix(host, "."+d) {
			out = append(out, c)
		}
	}
	return out
}

// headerOf serializes cookies into a Cookie header value.
func headerOf(cookies []*network.Cookie) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func namesOf(cookies []*network.Cookie) []string {
	out := make([]string, 0, len(cookies))
	for _, c := range cookies {
		out = append(out, c.Name)
	}
	return out
}
