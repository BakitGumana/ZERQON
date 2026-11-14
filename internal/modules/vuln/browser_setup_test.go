package vuln

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// fakeBrowserPath returns an executable that starts but never serves the
// devtools websocket, so chromedp's Allocate times out reading the WS url -
// the exact precondition that poisons a root browser context.
func fakeBrowserPath(t *testing.T) string {
	t.Helper()
	switch runtime.GOOS {
	case "windows":
		return "cmd"
	default:
		return "sh"
	}
}

// TestBrowserContextDeadAfterFailedAllocate pins the console-killer bug:
// chromedp v0.23 panics internally ("close of closed channel") when a root
// context whose first Allocate failed is reused - the retry re-runs
// Allocate, and the exit goroutine of the FIRST browser closes the channel
// the SECOND browser's exit goroutine also closes. The guard must flag the
// poisoned context so modules stop rendering instead of retrying.
func TestBrowserContextDeadAfterFailedAllocate(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	bctx, _ := newAllocator(parent, fakeBrowserPath(t),
		chromedp.WSURLReadTimeout(time.Second))

	err := chromedp.Do(bctx,
		chromedp.Navigate("http://127.0.0.1:1/"),
		chromedp.WaitReady("body"),
	)
	if err == nil {
		t.Fatal("expected the first render to fail against the fake browser")
	}
	if !browserContextDead(bctx) {
		t.Fatal("guard must flag the context as poisoned after a failed allocation")
	}
}
