package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestOnUnreachableFiresOnDeadTarget verifies the callback fires once after
// maxConsecFails consecutive transport failures, and that a success resets
// the streak.
func TestOnUnreachableFiresOnDeadTarget(t *testing.T) {
	var fired int32
	c, err := New(fastSettings(func(s *core.ScanSettings) {}))
	if err != nil {
		t.Fatal(err)
	}
	c.OnUnreachable = func() { atomic.AddInt32(&fired, 1) }

	// dead port: nothing listens here
	for i := 0; i < maxConsecFails+5; i++ {
		_, _ = c.Get(context.Background(), "http://127.0.0.1:1/nope", nil)
	}
	if atomic.LoadInt32(&fired) != 1 {
		t.Fatalf("OnUnreachable should fire exactly once, fired %d", fired)
	}
}

// TestFailStreakResetsOnSuccess verifies a success clears the streak.
func TestFailStreakResetsOnSuccess(t *testing.T) {
	var fired int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) {}))
	if err != nil {
		t.Fatal(err)
	}
	c.OnUnreachable = func() { atomic.AddInt32(&fired, 1) }

	// 9 failures (just under the threshold)...
	c.mu.Lock()
	c.failStreak = maxConsecFails - 2
	c.mu.Unlock()
	_, _ = c.Get(context.Background(), "http://127.0.0.1:1/nope", nil)

	// ...then a success must reset the streak
	if _, err := c.Get(context.Background(), ts.URL, nil); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	streak := c.failStreak
	c.mu.Unlock()
	if streak != 0 {
		t.Fatalf("success should reset the fail streak, got %d", streak)
	}
	if atomic.LoadInt32(&fired) != 0 {
		t.Error("OnUnreachable must not fire while the target is alive")
	}
}
