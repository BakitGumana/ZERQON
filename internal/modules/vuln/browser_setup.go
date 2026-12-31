package vuln

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/chromedp"
)

// NeedsNoSandbox reports whether browser launches should pass --no-sandbox.
// GitHub's Ubuntu runners block Chromium's user-namespace sandbox through
// AppArmor, so Chrome exits before loading a page in CI. Operator machines
// keep the sandbox unless ZERQON_CHROME_NO_SANDBOX=1 (for containers or
// other restricted hosts) is set explicitly.
func NeedsNoSandbox() bool {
	return os.Getenv("CI") != "" || os.Getenv("ZERQON_CHROME_NO_SANDBOX") == "1"
}

// headless browser plumbing shared by the browser and dom_xss modules.
// The browser must already be installed (Edge on Windows, Chrome elsewhere);
// when none is found the modules skip honestly rather than fake results.

// BrowserPath reports the path of an installed Chrome-family browser, for
// the doctor command and tooling outside the modules package.
func BrowserPath() (string, bool) { return browserExecPath() }

func browserExecPath() (string, bool) {
	if found := BrowserPaths(); len(found) > 0 {
		return found[0], true
	}
	return "", false
}

// BrowserPaths lists every installed Chrome-family browser, preferred first.
func BrowserPaths() []string {
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		candidates = []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
	case "darwin":
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	default:
		candidates = []string{
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
		}
	}
	var found []string
	for _, p := range candidates {
		if path, err := exec.LookPath(p); err == nil {
			found = append(found, path)
		}
	}
	return found
}

// newAllocator builds a headless allocator bound to the found browser and
// returns a ready browser context (v0.23 requires NewContext before Run).
func newAllocator(parent context.Context, execPath string, extra ...chromedp.ExecAllocatorOption) (context.Context, context.CancelFunc) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-extensions", true),
		// Edge under load (AV scan, many tabs) can miss the 20s default;
		// an allocation failure poisons the context, so give it headroom.
		chromedp.WSURLReadTimeout(45*time.Second),
	)
	opts = append(opts, extra...)
	if NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(parent, opts...)
	ctx, cancel := chromedp.NewContext(allocCtx)
	return ctx, func() {
		// Bounded teardown: chromedp v0.23's shutdown wait can wedge after a
		// stopped scan (waits forever for the browser reaper), which used to
		// hang the whole scan. Give it a grace period, then move on - a stuck
		// internal goroutine must never keep a scan from finishing.
		done := make(chan struct{})
		go func() {
			defer close(done)
			cancel()
			allocCancel()
		}()
		select {
		case <-done:
		case <-time.After(teardownGrace):
		}
	}
}

// teardownGrace bounds browser teardown so a wedged reaper cannot stall a scan.
const teardownGrace = 5 * time.Second

// errBrowserDead marks a poisoned browser session: its browser never
// allocated, so the context must not be used again.
var errBrowserDead = errors.New("browser context dead - stop rendering")

// browserSession guards every chromedp entry point of one root context.
//
// In chromedp v0.23 a root context whose first Allocate failed is POISONED:
// any later call re-runs Allocate on it, and when the first browser process
// exits chromedp closes an already-closed channel inside its own goroutine
// ("close of closed channel", allocate.go:361) - a panic that killed the
// whole console. The session marks itself dead after any call that leaves
// the browser unallocated (Listen can fail this way too - its error used to
// be discarded, which is exactly how a retry re-allocated the context) and
// then refuses every further call.
type browserSession struct {
	// mu serializes every chromedp entry point of this session. Concurrent
	// first calls on one context both race Allocate and panic inside
	// chromedp's exit goroutine just like a poisoned-context retry does.
	mu   sync.Mutex
	dead atomic.Bool
}

// Dead reports whether the session's browser never allocated.
func (s *browserSession) Dead() bool { return s.dead.Load() }

func (s *browserSession) markDeadIfPoisoned(ctx context.Context) {
	if c := chromedp.FromContext(ctx); c == nil || c.Browser == nil {
		s.dead.Store(true)
	}
}

// newBrowserSession builds a headless allocator, wraps it in a guarded
// session, and returns the root context (derive timeouts from it).
func newBrowserSession(parent context.Context, execPath string, extra ...chromedp.ExecAllocatorOption) (*browserSession, context.Context, context.CancelFunc) {
	ctx, teardown := newAllocator(parent, execPath, extra...)
	return &browserSession{}, ctx, teardown
}

// Do runs render steps on the shared tab.
func (s *browserSession) Do(ctx context.Context, steps ...chromedp.Action[chromedp.Void]) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return errBrowserDead
	}
	err := chromedp.Do(ctx, steps...)
	if err != nil {
		s.markDeadIfPoisoned(ctx)
	}
	return err
}

// Listen registers an event listener. Like Do it may allocate the browser.
func (s *browserSession) Listen(ctx context.Context, fn func(ev any)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return errBrowserDead
	}
	err := chromedp.Listen(ctx, fn)
	if err != nil {
		s.markDeadIfPoisoned(ctx)
	}
	return err
}

// browserRun runs one typed action. A free function because Go methods
// cannot have type parameters.
func browserRun[T any](s *browserSession, ctx context.Context, a chromedp.Action[T]) (T, error) {
	var zero T
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return zero, errBrowserDead
	}
	v, err := chromedp.Run[T](ctx, a)
	if err != nil {
		s.markDeadIfPoisoned(ctx)
	}
	return v, err
}
