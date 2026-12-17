package browserfetch

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSessionWithTabSerializesConcurrentCallers pins the console-killer bug:
// the campaign's browser tool ran chromedp.Run on the raw tab context while
// the console live view's screenshot poll ran on the same chromedp context.
// Two concurrent users on one chromedp context both Allocate and the losing
// allocator panics with "close of closed channel" inside chromedp's own
// goroutine, killing the whole process. WithTab must serialize every caller.
func TestSessionWithTabSerializesConcurrentCallers(t *testing.T) {
	// A synthetic booted session: WithTab only needs the lock, a live tab
	// context and a timeout - no browser process is started.
	s := &Session{started: true, booted: true, tabCtx: context.Background(), timeout: 5 * time.Second}
	var active, peak, calls int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.WithTab(context.Background(), func(ctx context.Context) error {
				atomic.AddInt32(&calls, 1)
				n := atomic.AddInt32(&active, 1)
				for {
					p := atomic.LoadInt32(&peak)
					if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
						break
					}
				}
				time.Sleep(10 * time.Millisecond)
				atomic.AddInt32(&active, -1)
				return nil
			}); err != nil {
				t.Errorf("WithTab: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls != 8 {
		t.Fatalf("WithTab ran fn %d times, want 8", calls)
	}
	if peak != 1 {
		t.Fatalf("peak concurrent tab users = %d, want 1 (concurrent chromedp access panics inside chromedp)", peak)
	}
}

// TestSharedWithTabRefusesDuringOperatorHold: the agent tool's serialized
// entry point keeps the lease contract - a hold refuses before booting.
func TestSharedWithTabRefusesDuringOperatorHold(t *testing.T) {
	s := newTestShared(t, time.Minute)
	s.TakeOver("op", "captcha")
	called := false
	err := s.WithTab(context.Background(), func(context.Context) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrOperatorHold) {
		t.Fatalf("WithTab during hold = %v, want ErrOperatorHold", err)
	}
	if called {
		t.Fatal("fn ran while the operator held the lease")
	}
}
