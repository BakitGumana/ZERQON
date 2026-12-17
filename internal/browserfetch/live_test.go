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
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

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
