package tools

// The browser tool (roadmap phase 1): the exploiter tier's eyes on JS-heavy
// targets - rendered content, JS evaluation, clicks, form fills, and
// screenshots as evidence. In-process like http/files: it is request
// execution, not process execution, and it reaches here only after the
// pipeline's gates, with the output framed afterwards (invariant 9).
//
// The same honesty rules as the scan modules apply: without an installed
// Chrome-family browser the tool fails closed with a plain message - it
// never fakes a result. Each call runs in a fresh headless tab (stateless
// tool calls; persistent login flows belong to the exploiter tier's session
// machinery). Navigation URLs go through the pipeline's target gate via
// GateURL - the browser may not leave the task's target any more than http
// may.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/BakitGumana/zerqon/internal/browserfetch"
	"github.com/BakitGumana/zerqon/internal/modules/vuln"
)

// Browser is the in-process browser tool.
type Browser struct {
	// ExecPath overrides browser discovery (tests, custom builds). Empty =
	// auto-detect Chrome/Edge exactly like the scan modules do.
	ExecPath string
}

func (b *Browser) Name() string { return "browser" }
func (b *Browser) Risk() Risk   { return RiskNetwork }

// Summary is the operator-facing one-liner (the capabilities panel reads
// it; Describe is the model's schema).
func (b *Browser) Summary() string {
	return "drive a real browser: navigate, render, eval JS, click, fill and screenshot (shared tab with operator take-over)"
}

func (b *Browser) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action":   {"type": "string", "enum": ["navigate","content","eval","click","fill","screenshot","storage","meta"]},
    "url":      {"type": "string", "description": "navigate/screenshot/storage: the URL to open (storage dumps the origin it belongs to)"},
    "selector": {"type": "string", "description": "click/fill: CSS selector"},
    "text":     {"type": "string", "description": "fill: the text to type"},
    "js":       {"type": "string", "description": "eval: JavaScript expression. Runs once and returns at once: a promise is NOT awaited. To read something async, have one eval store its result on window, then read it with one later eval. Do not poll with repeated evals: if the value is still missing on the second read, take another approach"}
  },
  "required": ["action"]
}`)
}

type browserArgs struct {
	Action   string `json:"action"`
	URL      string `json:"url,omitempty"`
	Selector string `json:"selector,omitempty"`
	Text     string `json:"text,omitempty"`
	JS       string `json:"js,omitempty"`
}

const browserTimeout = 30 * time.Second

func (b *Browser) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a browserArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("browser: args: %w", err)
	}
	// Scheme gate: the browser never opens file://, chrome://, data: -
	// even though the pipeline already gated the URL, the tool fails
	// closed on its own too (a tool that cannot escape is not argued out
	// of escaping, same rule as files).
	if a.URL != "" {
		u, err := url.Parse(a.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("browser: url %q must be http(s)", a.URL)
		}
	}
	// The shared browser (governance C): when wired, every action rides
	// the console's shared tab under the agent/operator lease.
	if env != nil && env.SharedBrowser != nil {
		return b.runShared(ctx, env, a)
	}
	// Capture the run's session before ctx plumbing: cookies are injected
	// into the fresh tab via CDP (the session never touches argv).
	var session *SessionCreds
	if env.sessionAllowed(a.URL) { // the cookie goes to the run's own hosts only
		session = env.Session
	}
	execPath := b.ExecPath
	if execPath == "" {
		found, ok := browserPath()
		if !ok {
			return &Result{Summary: "no browser installed",
				Output: []byte("No Chrome-family browser found; install Chrome or Edge. The browser tool never fakes results.")}, nil
		}
		execPath = found
	}

	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	tabCtx, teardown := newToolBrowser(ctx, execPath)
	defer teardown()

	// Session cookies into the fresh tab before any navigation (phase:
	// authed exploitation). Cookie header pairs are parsed with the same
	// helper the http tool's contract uses.
	if session != nil && !session.Empty() && a.URL != "" {
		u, _ := url.Parse(a.URL)
		for _, pair := range ParseCookieHeader(session.CookieA) {
			p := pair
			if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Func(func(c context.Context, tt *chromedp.Target) error {
				_, err := cdp.Call(c, tt, network.SetCookie, network.SetCookieParams{
					Name: p[0], Value: p[1], Domain: u.Hostname(), Path: "/",
				})
				return err
			})); err != nil {
				return nil, fmt.Errorf("browser: session cookie %q: %w", p[0], err)
			}
		}
	}

	switch a.Action {
	case "navigate":
		if a.URL == "" {
			return nil, fmt.Errorf("browser: navigate needs url")
		}
		if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Navigate(a.URL)); err != nil {
			return nil, fmt.Errorf("browser: navigate: %w", err)
		}
		title, _ := chromedp.Run[string](tabCtx, chromedp.Title())
		return &Result{Summary: fmt.Sprintf("navigated to %s (title %q)", a.URL, title),
			Output: []byte(title)}, nil
	case "content":
		html, err := chromedp.Run[string](tabCtx, chromedp.OuterHTML("html"))
		if err != nil {
			return nil, fmt.Errorf("browser: content: %w", err)
		}
		if len(html) > 512*1024 {
			html = html[:512*1024] + "\n…(truncated at 512 KiB)"
		}
		return &Result{Summary: fmt.Sprintf("rendered %d chars", len(html)), Output: []byte(html)}, nil
	case "eval":
		if strings.TrimSpace(a.JS) == "" {
			return nil, fmt.Errorf("browser: eval needs js")
		}
		v, err := chromedp.Run[any](tabCtx, chromedp.Evaluate[any](a.JS))
		if err != nil {
			return nil, fmt.Errorf("browser: eval: %w", err)
		}
		out := formatBrowserEval(v)
		return &Result{Summary: fmt.Sprintf("eval -> %d chars", len(out)), Output: out}, nil
	case "click":
		if a.Selector == "" {
			return nil, fmt.Errorf("browser: click needs selector")
		}
		if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Click(a.Selector)); err != nil {
			return nil, fmt.Errorf("browser: click: %w", err)
		}
		return &Result{Summary: "clicked " + a.Selector, Output: []byte("ok")}, nil
	case "fill":
		if a.Selector == "" || a.Text == "" {
			return nil, fmt.Errorf("browser: fill needs selector and text")
		}
		if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.SendKeys(a.Selector, a.Text)); err != nil {
			return nil, fmt.Errorf("browser: fill: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("filled %s (%d chars)", a.Selector, len(a.Text)), Output: []byte("ok")}, nil
	case "screenshot":
		if a.URL == "" {
			return nil, fmt.Errorf("browser: screenshot needs url")
		}
		if env.TaskDir == "" {
			return nil, fmt.Errorf("browser: no task directory wired for screenshots")
		}
		if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Navigate(a.URL)); err != nil {
			return nil, fmt.Errorf("browser: navigate: %w", err)
		}
		shot, err := chromedp.Run[[]byte](tabCtx, chromedp.FullScreenshot(100))
		if err != nil {
			return nil, fmt.Errorf("browser: screenshot: %w", err)
		}
		dir := filepath.Join(env.TaskDir, "screenshots")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		name := fmt.Sprintf("shot-%d.png", time.Now().UnixNano())
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, shot, 0o600); err != nil {
			return nil, fmt.Errorf("browser: write screenshot: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("screenshot %s -> %s", a.URL, name), Output: []byte(path)}, nil
	case "storage":
		// Storage is origin-scoped: a URL is required so the dump has an
		// honest origin, and the tab navigates there first.
		if a.URL == "" {
			return nil, fmt.Errorf("browser: storage needs url (the origin to dump)")
		}
		if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Navigate(a.URL)); err != nil {
			return nil, fmt.Errorf("browser: navigate: %w", err)
		}
		out, err := browserStorageDump(tabCtx)
		if err != nil {
			return nil, err
		}
		return &Result{Summary: fmt.Sprintf("storage dump of %s", uHost(a.URL)), Output: out}, nil
	case "meta":
		// Where did we actually end up? Reports the POST-redirect truth:
		// final URL, title, readyState - what a naked navigate's title
		// alone cannot tell the model.
		if a.URL != "" {
			if _, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Navigate(a.URL)); err != nil {
				return nil, fmt.Errorf("browser: navigate: %w", err)
			}
		}
		href, err := chromedp.Run[string](tabCtx, chromedp.Evaluate[string]("location.href"))
		if err != nil {
			return nil, fmt.Errorf("browser: meta: %w", err)
		}
		title, _ := chromedp.Run[string](tabCtx, chromedp.Title())
		ready, _ := chromedp.Run[string](tabCtx, chromedp.Evaluate[string]("document.readyState"))
		body, _ := json.Marshal(map[string]string{"url": href, "title": title, "ready_state": ready})
		return &Result{Summary: fmt.Sprintf("meta: %s (title %q, %s)", href, title, ready), Output: body}, nil
	default:
		return nil, fmt.Errorf("browser: unknown action %q", a.Action)
	}
}

// browserStorageDump marshals the tab's current origin: cookies (with
// values - the operator's authorized run; the http tool already sends
// them), localStorage and sessionStorage, each bounded.
func browserStorageDump(tabCtx context.Context) ([]byte, error) {
	cookies, err := browserCookies(tabCtx)
	if err != nil {
		return nil, fmt.Errorf("browser: storage cookies: %w", err)
	}
	type cookieView struct {
		Name     string `json:"name"`
		Value    string `json:"value"`
		Domain   string `json:"domain"`
		Path     string `json:"path"`
		HTTPOnly bool   `json:"http_only"`
		Secure   bool   `json:"secure"`
	}
	views := make([]cookieView, 0, len(cookies))
	for i, c := range cookies {
		if i >= 100 {
			break
		}
		views = append(views, cookieView{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, HTTPOnly: c.HTTPOnly, Secure: c.Secure})
	}
	const storeJS = `(function(s){var o={};for(var i=0;i<s.length;i++){var k=s.key(i);o[k]=s.getItem(k);}return JSON.stringify(o);})`
	local, lerr := chromedp.Run[string](tabCtx, chromedp.Evaluate[string](storeJS+"(localStorage)"))
	if lerr != nil {
		return nil, fmt.Errorf("browser: storage local: %w", lerr)
	}
	session, serr := chromedp.Run[string](tabCtx, chromedp.Evaluate[string](storeJS+"(sessionStorage)"))
	if serr != nil {
		return nil, fmt.Errorf("browser: storage session: %w", serr)
	}
	out, err := json.Marshal(map[string]json.RawMessage{
		"cookies":         mustMarshalJSON(views),
		"local_storage":   rawJSONOrEmpty(local),
		"session_storage": rawJSONOrEmpty(session),
	})
	if err != nil {
		return nil, err
	}
	if len(out) > 256*1024 {
		out = append(out[:256*1024], []byte("\n…(truncated at 256 KiB)")...)
	}
	return out, nil
}

// browserCookies fetches every cookie visible to the tab's current origin.
func browserCookies(tabCtx context.Context) ([]*network.Cookie, error) {
	var out []*network.Cookie
	_, err := chromedp.Run[chromedp.Void](tabCtx, chromedp.Func(func(c context.Context, tt *chromedp.Target) error {
		res, err := cdp.Call(c, tt, network.GetCookies, network.GetCookiesParams{})
		if err != nil {
			return err
		}
		out = res.Cookies
		return nil
	}))
	return out, err
}

// mustMarshalJSON marshals v or yields the JSON null literal - the dump
// never fails on an unmarshalable cookie field.
func mustMarshalJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

// rawJSONOrEmpty parses a JS JSON.stringify result; a non-JSON answer
// becomes the honest string form instead of a broken document.
func rawJSONOrEmpty(s string) json.RawMessage {
	if s == "" || !json.Valid([]byte(s)) {
		b, _ := json.Marshal(s)
		return b
	}
	return json.RawMessage(s)
}

// uHost returns the host of a URL for summaries.
func uHost(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return raw
}

// runShared executes the action on the console's shared tab (governance C).
// While the operator's lease is active every agent action is refused as a
// RESULT - the model reads the refusal and asks for the browser back via
// ask_operator instead of retrying blind.
func (b *Browser) runShared(ctx context.Context, env *Env, a browserArgs) (*Result, error) {
	sb := env.SharedBrowser
	if err := sb.AgentGuard(); err != nil {
		return &Result{
			Summary: "refused: the operator holds the shared browser",
			Output: []byte("The operator has taken over the shared browser (live take-over, e.g. captcha or 2FA). " +
				"Do not retry browser actions; continue other work or use ask_operator to ask for the browser back."),
		}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()

	// Every direct CDP action on the shared tab goes through sb.WithTab: the
	// session lock serializes it with RenderPage and the console's 1.5s
	// live-view screenshot poll. Calling chromedp.Run on the raw tab context
	// raced that poll, both callers Allocated the same chromedp context, and
	// the losing allocator panicked with "close of closed channel" inside a
	// chromedp goroutine - which killed the whole console process.
	fail := func(err error, format string, args ...any) (*Result, error) {
		if errors.Is(err, browserfetch.ErrOperatorHold) {
			return b.runSharedRefused(), nil
		}
		args = append(args, err)
		return nil, fmt.Errorf(format, args...)
	}

	// Session cookies still apply on the shared tab (authed runs).
	if !env.Session.Empty() && a.URL != "" && env.sessionAllowed(a.URL) {
		u, _ := url.Parse(a.URL)
		for _, pair := range ParseCookieHeader(env.Session.CookieA) {
			p := pair
			if err := sb.WithTab(ctx, func(tabCtx context.Context) error {
				_, cerr := chromedp.Run[chromedp.Void](tabCtx, chromedp.Func(func(c context.Context, tt *chromedp.Target) error {
					_, err := cdp.Call(c, tt, network.SetCookie, network.SetCookieParams{
						Name: p[0], Value: p[1], Domain: u.Hostname(), Path: "/",
					})
					return err
				}))
				return cerr
			}); err != nil {
				return fail(err, "browser: session cookie %q: %w", p[0])
			}
		}
	}

	switch a.Action {
	case "navigate":
		if a.URL == "" {
			return nil, fmt.Errorf("browser: navigate needs url")
		}
		// RenderPage re-checks the lease and settles the DOM.
		status, _, _, rerr := sb.RenderPage(ctx, a.URL)
		if rerr != nil {
			return fail(rerr, "browser: navigate: %w")
		}
		title, terr := sharedTabRun(sb, ctx, chromedp.Title())
		if terr != nil {
			return fail(terr, "browser: navigate: %w")
		}
		return &Result{Summary: fmt.Sprintf("navigated to %s (status %d, title %q)", a.URL, status, title),
			Output: []byte(title)}, nil
	case "content":
		if a.URL != "" {
			if _, _, _, rerr := sb.RenderPage(ctx, a.URL); rerr != nil {
				return fail(rerr, "browser: navigate: %w")
			}
		}
		html, err := sharedTabRun(sb, ctx, chromedp.OuterHTML("html"))
		if err != nil {
			return fail(err, "browser: content: %w")
		}
		if len(html) > 512*1024 {
			html = html[:512*1024] + "\n…(truncated at 512 KiB)"
		}
		return &Result{Summary: fmt.Sprintf("rendered %d chars", len(html)), Output: []byte(html)}, nil
	case "eval":
		if strings.TrimSpace(a.JS) == "" {
			return nil, fmt.Errorf("browser: eval needs js")
		}
		v, err := sharedTabRun(sb, ctx, chromedp.Evaluate[any](a.JS))
		if err != nil {
			return fail(err, "browser: eval: %w")
		}
		out := formatBrowserEval(v)
		return &Result{Summary: fmt.Sprintf("eval -> %d chars", len(out)), Output: out}, nil
	case "click":
		if a.Selector == "" {
			return nil, fmt.Errorf("browser: click needs selector")
		}
		if _, err := sharedTabRun(sb, ctx, chromedp.Click(a.Selector)); err != nil {
			return fail(err, "browser: click: %w")
		}
		return &Result{Summary: "clicked " + a.Selector, Output: []byte("ok")}, nil
	case "fill":
		if a.Selector == "" || a.Text == "" {
			return nil, fmt.Errorf("browser: fill needs selector and text")
		}
		if _, err := sharedTabRun(sb, ctx, chromedp.SendKeys(a.Selector, a.Text)); err != nil {
			return fail(err, "browser: fill: %w")
		}
		return &Result{Summary: fmt.Sprintf("filled %s (%d chars)", a.Selector, len(a.Text)), Output: []byte("ok")}, nil
	case "screenshot":
		if a.URL != "" {
			if _, _, _, rerr := sb.RenderPage(ctx, a.URL); rerr != nil {
				return fail(rerr, "browser: navigate: %w")
			}
		}
		shot, err := sharedTabRun(sb, ctx, chromedp.FullScreenshot(100))
		if err != nil {
			return fail(err, "browser: screenshot: %w")
		}
		dir := filepath.Join(env.TaskDir, "screenshots")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		name := fmt.Sprintf("shot-%d.png", time.Now().UnixNano())
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, shot, 0o600); err != nil {
			return nil, fmt.Errorf("browser: write screenshot: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("screenshot -> %s", name), Output: []byte(path)}, nil
	case "storage":
		if a.URL == "" {
			return nil, fmt.Errorf("browser: storage needs url (the origin to dump)")
		}
		if _, _, _, rerr := sb.RenderPage(ctx, a.URL); rerr != nil {
			return fail(rerr, "browser: navigate: %w")
		}
		var out []byte
		err := sb.WithTab(ctx, func(tabCtx context.Context) error {
			dump, derr := browserStorageDump(tabCtx)
			out = dump
			return derr
		})
		if err != nil {
			return fail(err, "browser: storage: %w")
		}
		return &Result{Summary: fmt.Sprintf("storage dump of %s", uHost(a.URL)), Output: out}, nil
	case "meta":
		if a.URL != "" {
			if _, _, _, rerr := sb.RenderPage(ctx, a.URL); rerr != nil {
				return fail(rerr, "browser: navigate: %w")
			}
		}
		href, err := sharedTabRun(sb, ctx, chromedp.Evaluate[string]("location.href"))
		if err != nil {
			return fail(err, "browser: meta: %w")
		}
		title, terr := sharedTabRun(sb, ctx, chromedp.Title())
		if terr != nil {
			return fail(terr, "browser: meta: %w")
		}
		ready, rerr := sharedTabRun(sb, ctx, chromedp.Evaluate[string]("document.readyState"))
		if rerr != nil {
			return fail(rerr, "browser: meta: %w")
		}
		body, _ := json.Marshal(map[string]string{"url": href, "title": title, "ready_state": ready})
		return &Result{Summary: fmt.Sprintf("meta: %s (title %q, %s)", href, title, ready), Output: body}, nil
	default:
		return nil, fmt.Errorf("browser: unknown action %q", a.Action)
	}
}

// sharedTabRun runs one typed chromedp action on the shared tab under the
// session lock (see SharedBrowser.WithTab). A free function because Go
// methods cannot have type parameters.
// formatBrowserEval renders a JS evaluation result for the model. Strings
// pass through unquoted (JSON.stringify output keeps its old shape); any
// other JSON value (object, array, number, bool, null) is serialized as
// JSON. Evaluating into string before failed on every non-string expression
// ("json: cannot unmarshal object into Go value of type string").
func formatBrowserEval(v any) []byte {
	if v == nil {
		return []byte("null")
	}
	if s, ok := v.(string); ok {
		return []byte(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(fmt.Sprint(v))
	}
	return b
}

func sharedTabRun[T any](sb *browserfetch.SharedBrowser, ctx context.Context, a chromedp.Action[T]) (T, error) {
	var out T
	err := sb.WithTab(ctx, func(tabCtx context.Context) error {
		v, rerr := chromedp.Run[T](tabCtx, a)
		out = v
		return rerr
	})
	return out, err
}

func (b *Browser) runSharedRefused() *Result {
	return &Result{
		Summary: "refused: the operator holds the shared browser",
		Output: []byte("The operator has taken over the shared browser mid-action. " +
			"Do not retry browser actions; continue other work or use ask_operator to ask for the browser back."),
	}
}

// browserPath mirrors the scan modules' discovery without importing them
// (modules import core; tools must stay core-free).
func browserPath() (string, bool) {
	for _, p := range browserCandidates() {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

func browserCandidates() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	default:
		return []string{
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
		}
	}
}

// newToolBrowser allocates one guarded headless tab. The v0.23 poisoned-
// context lessons from the scan modules apply: a failed allocation must
// never be reused, and teardown is bounded so a wedged reaper cannot stall
// the caller.
func newToolBrowser(parent context.Context, execPath string) (context.Context, context.CancelFunc) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.WSURLReadTimeout(45*time.Second),
	)
	if vuln.NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(parent, opts...)
	ctx, cancel := chromedp.NewContext(allocCtx)
	return ctx, func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cancel()
			allocCancel()
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}
