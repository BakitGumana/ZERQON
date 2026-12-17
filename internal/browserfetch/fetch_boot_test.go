package browserfetch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// failingExecPath returns an executable that starts and exits immediately
// without speaking the DevTools protocol. With it the allocator fails AFTER
// it has consumed the context's allocation token and spawned the process-exit
// goroutine - the exact chromedp v0.23 poisoned-context condition.
func failingExecPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		p := filepath.Join(root, "System32", "where.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		t.Skip("where.exe not available")
	}
	for _, p := range []string{"/bin/false", "/usr/bin/false"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("no /bin/false available")
	return ""
}

// TestFetcherFailedAllocationDoesNotPoisonContext pins the console-killer
// guard: when the very first chromedp.Run on a fresh context fails during
// Allocate (the browser process exits before DevTools connects), chromedp
// leaves the context poisoned - a second Run on it re-allocates and its exit
// goroutine panics with "close of closed channel" (allocate.go:361) inside
// chromedp's own goroutine, unrecoverable. Fetch must treat a failed boot as
// fatal for that context and return an error instead of issuing another Run.
func TestFetcherFailedAllocationDoesNotPoisonContext(t *testing.T) {
	exe := failingExecPath(t)
	f := &Fetcher{execPath: exe, timeout: 10 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := f.Fetch(ctx, "http://127.0.0.1:1/", nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Fetch succeeded with an executable that is not a browser")
		}
		t.Logf("Fetch failed cleanly: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("Fetch did not return after a failed browser allocation")
	}
	// Give a would-be second allocator's exit goroutine time to blow up.
	time.Sleep(500 * time.Millisecond)
}
