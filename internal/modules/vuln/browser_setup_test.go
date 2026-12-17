package vuln

import (
	"context"
	"errors"
	"runtime"
	"sync"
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

// TestBrowserSessionPoisonedAfterFailedAllocate pins the console-killer bug:
// chromedp v0.23 panics internally ("close of closed channel",
// allocate.go:361) when a root context whose first Allocate failed is used
// again - the retry re-runs Allocate, and the exit goroutine of the FIRST
// browser closes the channel that the SECOND browser's exit goroutine also
// closes. That panic killed the whole console. The session must mark itself
// dead after the failed call and refuse every later call.
func TestBrowserSessionPoisonedAfterFailedAllocate(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, root, teardown := newBrowserSession(parent, fakeBrowserPath(t),
		chromedp.WSURLReadTimeout(time.Second))
	defer teardown()
	bctx, bcancel := context.WithTimeout(root, 10*time.Second)
	defer bcancel()

	err := sess.Do(bctx,
		chromedp.Navigate("http://127.0.0.1:1/"),
		chromedp.WaitReady("body"),
	)
	if err == nil {
		t.Fatal("expected the first render to fail against the fake browser")
	}
	if !sess.Dead() {
		t.Fatal("session must mark itself dead after a failed allocation")
	}

	// The second call must bounce off the session guard. Without the guard
	// it re-allocates and chromedp's exit goroutine panics asynchronously
	// (killing the whole test binary - a crash here IS the regression).
	err2 := sess.Do(bctx,
		chromedp.Navigate("http://127.0.0.1:1/"),
		chromedp.WaitReady("body"),
	)
	if !errors.Is(err2, errBrowserDead) {
		t.Fatalf("second Do must return errBrowserDead, got %v", err2)
	}
	// give any would-be async panic time to fire if the guard ever regresses
	time.Sleep(500 * time.Millisecond)
}

// TestBrowserSessionConcurrentFirstCallsAreSerialized: two goroutines calling
// chromedp on the same unallocated context both enter Allocate and panic in
// the losing exit goroutine. The session lock must serialize them and the
// dead flag must bounce the rest after the first failed allocation.
func TestBrowserSessionConcurrentFirstCallsAreSerialized(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, root, teardown := newBrowserSession(parent, fakeBrowserPath(t),
		chromedp.WSURLReadTimeout(time.Second))
	defer func() {
		sess.dead.Store(true)
		teardown()
	}()
	bctx, bcancel := context.WithTimeout(root, 10*time.Second)
	defer bcancel()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sess.Do(bctx, chromedp.Navigate("http://127.0.0.1:1/"))
		}()
	}
	wg.Wait()
	time.Sleep(500 * time.Millisecond)
	if !sess.Dead() {
		t.Fatal("session must be dead after the first allocation failure")
	}
}
