package core

// v4 A4 (H-38/H-39): per-host slicing + breaker. A hostile host must trip
// its own breaker and stop consuming the scan's global budget; a healthy
// host is never starved by a neighbor.

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostLimiterSlicesRatePerHost(t *testing.T) {
	// default fraction 1.0: a single-host scan pays no extra rate cost -
	// the global bucket arbitrates, the per-host cap matters in competition
	h := NewHostLimiter(10, HostLimiterConfig{MaxInFlight: 100})
	a := h.stateForPublic("http://a.test/x", 10)
	b := h.stateForPublic("http://b.test/x", 10)
	if a == b {
		t.Fatal("hosts must have separate state")
	}
	if a.bucket.Rate() != 10 || b.bucket.Rate() != 10 {
		t.Fatalf("default per-host rate = %v/%v, want 10/10 (global)", a.bucket.Rate(), b.bucket.Rate())
	}
	// an explicit fraction caps each host's share
	h2 := NewHostLimiter(10, HostLimiterConfig{HostRateFraction: 0.5, MaxInFlight: 100})
	c := h2.stateForPublic("http://c.test/x", 10)
	if c.bucket.Rate() != 5 {
		t.Fatalf("explicit fraction: rate = %v, want 5", c.bucket.Rate())
	}
}

func TestHostBreakerTripsAndRecovers(t *testing.T) {
	h := NewHostLimiter(10, HostLimiterConfig{FailThreshold: 3, OpenCooldown: 20 * time.Millisecond})
	url := "http://bad.test/x"
	for i := 0; i < 3; i++ {
		if err := h.Gate(context.Background(), url, 10); err != nil {
			t.Fatalf("gate %d: %v", i, err)
		}
		h.Release(url, false)
	}
	// breaker open: Gate refuses
	if err := h.Gate(context.Background(), url, 10); err != ErrHostCircuitOpen {
		t.Fatalf("breaker must be open, got %v", err)
	}
	if h.OpenHosts() != 1 {
		t.Fatalf("OpenHosts = %d, want 1", h.OpenHosts())
	}
	// cooldown elapses -> half-open, success closes it
	time.Sleep(25 * time.Millisecond)
	if err := h.Gate(context.Background(), url, 10); err != nil {
		t.Fatalf("half-open gate refused: %v", err)
	}
	h.Release(url, true)
	if h.OpenHosts() != 0 {
		t.Fatalf("breaker must close after a success, OpenHosts=%d", h.OpenHosts())
	}
}

func TestHostBreakerIsPerHost(t *testing.T) {
	h := NewHostLimiter(10, HostLimiterConfig{FailThreshold: 2, OpenCooldown: time.Second})
	bad := "http://bad2.test/x"
	good := "http://good.test/x"
	for i := 0; i < 3; i++ {
		_ = h.Gate(context.Background(), bad, 10)
		h.Release(bad, false)
	}
	if err := h.Gate(context.Background(), bad, 10); err != ErrHostCircuitOpen {
		t.Fatalf("bad host must trip, got %v", err)
	}
	// the healthy host is untouched by its neighbor's failures
	if err := h.Gate(context.Background(), good, 10); err != nil {
		t.Fatalf("healthy host must not be starved: %v", err)
	}
	h.Release(good, true)
}

func TestHostLimiterInFlightBackpressure(t *testing.T) {
	h := NewHostLimiter(10, HostLimiterConfig{MaxInFlight: 2})
	url := "http://busy.test/x"
	for i := 0; i < 2; i++ {
		if err := h.Gate(context.Background(), url, 10); err != nil {
			t.Fatalf("gate %d: %v", i, err)
		}
		// note: not released -> slots stay occupied
	}
	// saturated: the third gate must BLOCK (backpressure), not refuse -
	// refusing would silently drop probes and change scan outcomes
	done := make(chan error, 1)
	go func() { done <- h.Gate(context.Background(), url, 10) }()
	select {
	case err := <-done:
		t.Fatalf("saturated host must block, not refuse (got %v)", err)
	case <-time.After(60 * time.Millisecond):
		// still waiting: correct
	}
	h.Release(url, true) // frees a slot -> the blocked gate proceeds
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("gate after release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked gate never proceeded after release")
	}
}

func TestHostLimiterConcurrent(t *testing.T) {
	h := NewHostLimiter(100, HostLimiterConfig{MaxInFlight: 50, FailThreshold: 1000})
	var accepted int64
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			u := "http://h" + string(rune('a'+n%4)) + ".test/x"
			for j := 0; j < 20; j++ {
				if err := h.Gate(context.Background(), u, 100); err == nil {
					atomic.AddInt64(&accepted, 1)
					h.Release(u, true)
				}
			}
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock under concurrency")
	}
	if accepted == 0 {
		t.Fatal("no requests accepted under concurrency")
	}
}
