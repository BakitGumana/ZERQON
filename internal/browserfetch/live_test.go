package browserfetch

// Live shared-tab race test: opt-in, boots a real headless Chrome/Edge.
// Run with: ZERQON_LIVE_BROWSER=1 go test ./internal/browserfetch -run Live -v
//
// It reproduces the autonomous-run console crash: the console's live view
// polls Screenshot every 1.5s while the campaign's browser tool drives the
// same tab through WithTab. Before serialization the two chromedp.Run calls
// on one context raced and chromedp panicked with "close of closed channel"
// in its own goroutine, killing the console process. A panic here fails the
// test binary; survival is the assertion.

import (
	"bytes"
	"context"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// TestLiveFetcherConcurrentCallsDoNotRace: the v1 module ladder runs its
// modules in parallel and each challenge-walled fetch shares one Fetcher.
// Every Fetch gets its own allocator/context, so concurrent calls must each
// allocate independently without chromedp double-allocating a context.
func TestLiveFetcherConcurrentCallsDoNotRace(t *testing.T) {
	if os.Getenv("ZERQON_LIVE_BROWSER") == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the live fetcher race test")
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>fetch-race</title></head><body><p id="ok">ok</p></body></html>`))
	}))
	defer page.Close()

	f, err := New()
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var ok, firstErr int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			br, ferr := f.Fetch(ctx, page.URL, nil)
			if ferr != nil {
				if atomic.AddInt32(&firstErr, 1) == 1 {
					t.Logf("Fetch error: %v", ferr)
				}
				return
			}
			if br != nil && br.Status == 200 {
				atomic.AddInt32(&ok, 1)
			}
		}()
	}
	wg.Wait()
	if ok != 6 {
		t.Fatalf("concurrent Fetcher.Fetch: %d/6 succeeded (survived, no chromedp panic)", ok)
	}
}

func TestLiveSharedTabScreenshotAndAgentActionsDoNotRace(t *testing.T) {
	if os.Getenv("ZERQON_LIVE_BROWSER") == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the live shared-tab race test")
	}
	sb, err := NewShared()
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	defer sb.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, _, berr := sb.Screenshot(ctx); berr != nil {
		t.Fatalf("boot shared browser: %v", berr)
	}

	var shots, evals, firstErrOnce int32
	var wg sync.WaitGroup
	// the live view's poller
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 25 && ctx.Err() == nil; i++ {
			if _, _, serr := sb.Screenshot(ctx); serr == nil {
				atomic.AddInt32(&shots, 1)
			}
		}
	}()
	// the campaign's browser tool (eval via WithTab), several workers
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25 && ctx.Err() == nil; i++ {
				eerr := sb.WithTab(ctx, func(tabCtx context.Context) error {
					v, rerr := chromedp.Run[string](tabCtx, chromedp.Evaluate[string]("String(1+1)"))
					if rerr == nil && v != "2" {
						t.Errorf("eval result = %q, want 2", v)
					}
					return rerr
				})
				if eerr == nil {
					atomic.AddInt32(&evals, 1)
				} else if atomic.AddInt32(&firstErrOnce, 1) == 1 {
					t.Logf("WithTab error: %v", eerr)
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		t.Fatalf("race test timed out: shots=%d evals=%d", shots, evals)
	}
	if shots == 0 || evals == 0 {
		t.Fatalf("no work ran: shots=%d evals=%d", shots, evals)
	}
	t.Logf("survived: %d screenshots + %d serialized agent evals", shots, evals)
}

func TestLiveSetViewportResizesTheFrame(t *testing.T) {
	if os.Getenv("ZERQON_LIVE_BROWSER") == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the live viewport test")
	}
	sb, err := NewShared()
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	defer sb.Close()
	// First size is set before boot, the second on the running browser, the
	// third is below the desktop minimum.
	for _, c := range []struct{ w, h, wantW, wantH int64 }{
		{1500, 700, 1500, 700}, {1920, 1080, 1920, 1080}, {300, 100, 1024, 200},
	} {
		if err := sb.SetViewport(c.w, c.h); err != nil {
			t.Fatalf("SetViewport(%d, %d): %v", c.w, c.h, err)
		}
		shot, _, err := sb.Screenshot(context.Background())
		if err != nil {
			t.Fatalf("screenshot: %v", err)
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(shot))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if int64(cfg.Width) != c.wantW || int64(cfg.Height) != c.wantH {
			t.Errorf("frame = %dx%d, want %dx%d", cfg.Width, cfg.Height, c.wantW, c.wantH)
		}
	}
}

func TestLiveSessionRecoversFromABrowserCrash(t *testing.T) {
	if os.Getenv("ZERQON_LIVE_BROWSER") == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the live crash test")
	}
	sb, err := NewShared(WithSharedProfile(t.TempDir()))
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	defer sb.Close()
	if _, _, err := sb.Screenshot(context.Background()); err != nil {
		t.Fatalf("boot: %v", err)
	}
	dead := sb.session.tabCtx
	if err := chromedp.FromContext(dead).Browser.Process().Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case <-dead.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the tab context outlived its browser")
	}
	if _, _, err := sb.Screenshot(context.Background()); err != nil {
		t.Fatalf("no recovery after the crash: %v", err)
	}
}
