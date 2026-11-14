package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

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

// TestThrottlingTargetDoesNotCancel pins the false positive that ended real
// scans after ~60 requests: a live server that DROPS scanner traffic under
// load (connection resets on every scan path) must not trigger
// OnUnreachable, because the liveness probe (root answers 200) proves the
// target is up. The streak resets and the scan continues.
func TestThrottlingTargetDoesNotCancel(t *testing.T) {
	var fired int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.WriteHeader(200) // liveness probe target: server is up
			return
		}
		panic(http.ErrAbortHandler) // every scan path: connection reset
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.Target = ts.URL }))
	if err != nil {
		t.Fatal(err)
	}
	c.OnUnreachable = func() { atomic.AddInt32(&fired, 1) }

	for i := 0; i < maxConsecFails*2; i++ {
		if _, err := c.Get(context.Background(), ts.URL+"/scanme", nil); err == nil {
			t.Fatal("expected scan-path requests to fail")
		}
	}
	if atomic.LoadInt32(&fired) != 0 {
		t.Fatal("OnUnreachable fired against a live-but-throttling target")
	}
	c.mu.Lock()
	streak := c.failStreak
	c.mu.Unlock()
	if streak != 0 {
		t.Fatalf("streak should reset after a successful probe, got %d", streak)
	}
}

// TestRecoveringTargetRidesOutTheStorm: a fragile server that refuses
// connections for a while (observed on real LMS targets: 25/40 plain
// requests time out under modest load, then it recovers) must NOT cancel
// the scan - the probe window waits for the recovery.
func TestRecoveringTargetRidesOutTheStorm(t *testing.T) {
	var fired int32
	start := time.Now()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if time.Since(start) < 8*time.Second {
			panic(http.ErrAbortHandler) // storm: refuse everything
		}
		w.WriteHeader(200) // recovered
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.Target = ts.URL }))
	if err != nil {
		t.Fatal(err)
	}
	c.OnUnreachable = func() { atomic.AddInt32(&fired, 1) }

	for i := 0; i < maxConsecFails+3; i++ {
		if _, err := c.Get(context.Background(), ts.URL+"/scanme", nil); err == nil && time.Since(start) < 8*time.Second {
			t.Fatal("expected requests to fail during the storm")
		}
	}
	if atomic.LoadInt32(&fired) != 0 {
		t.Fatal("OnUnreachable fired even though the target recovered within the probe window")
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
