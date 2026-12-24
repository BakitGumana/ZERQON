package core

// Per-host rate limiting + circuit breaker (v4 A4, register H-38/H-39):
// the shared TokenBucket is one global budget - a hostile or dead host can
// starve every other module of it, and one slow host can burn the whole
// scan's wall time. HostLimiter gives every host its own slice of the rate,
// its own in-flight cap, and its own breaker: a host that keeps failing
// trips OPEN for itself and stops consuming the scan's budget at all.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// ErrHostCircuitOpen is returned when a host's breaker is open. Callers
// MUST treat it as skip+log+feedback - never as a scan-fatal error.
var ErrHostCircuitOpen = errors.New("host circuit open (per-host breaker): requests to this host paused")

// HostLimiterConfig tunes the per-host slicing. Zero values take defaults.
type HostLimiterConfig struct {
	// HostRateFraction is each host's share of the global rate (0 < f <= 1).
	HostRateFraction float64
	// MaxInFlight caps concurrent requests per host (0 = unlimited).
	MaxInFlight int
	// FailThreshold consecutive failures open the breaker (0 = 8).
	FailThreshold int
	// OpenCooldown is how long the breaker stays open before a half-open
	// probe is allowed (0 = 15s).
	OpenCooldown time.Duration
}

// hostState is one host's limiter + breaker.
type hostState struct {
	bucket     *TokenBucket
	inFlight   int
	failStreak int
	openedAt   time.Time // zero = closed
}

// HostLimiter gates requests per host. Safe for concurrent use.
type HostLimiter struct {
	mu    sync.Mutex
	free  *sync.Cond // broadcast when an in-flight slot frees (backpressure)
	cfg   HostLimiterConfig
	now   func() time.Time
	hosts map[string]*hostState
}

// NewHostLimiter builds a limiter; globalRate is the scan's tokens/second.
// The default per-host fraction is 1.0: on a single-host scan the host IS
// the scan, and slicing its rate in half would needlessly halve throughput
// (observed: scraper suite timeouts). The global TokenBucket still
// arbitrates total throughput; the per-host cap matters only when multiple
// hosts compete, where no single host may exceed the scan's own rate.
func NewHostLimiter(globalRate float64, cfg HostLimiterConfig) *HostLimiter {
	if cfg.HostRateFraction <= 0 || cfg.HostRateFraction > 1 {
		cfg.HostRateFraction = 1.0
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = 8
	}
	if cfg.FailThreshold <= 0 {
		cfg.FailThreshold = 8
	}
	if cfg.OpenCooldown <= 0 {
		cfg.OpenCooldown = 15 * time.Second
	}
	hl := &HostLimiter{
		cfg:   cfg,
		now:   time.Now,
		hosts: map[string]*hostState{},
	}
	hl.free = sync.NewCond(&hl.mu)
	return hl
}

// hostKey normalizes a raw URL to a host key (lowercased host[:port]).
func hostKey(rawURL string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	return strings.ToLower(u)
}

func (h *HostLimiter) stateFor(key string, globalRate float64) *hostState {
	st, ok := h.hosts[key]
	if !ok {
		rate := globalRate * h.cfg.HostRateFraction
		if rate < 0.5 {
			rate = 0.5 // always progress (mirrors TokenBucket.Reduce floor)
		}
		st = &hostState{bucket: NewTokenBucket(rate, 1, 0)}
		h.hosts[key] = st
	}
	return st
}

// Gate must be called before every request to host. It returns
// ErrHostCircuitOpen when the host's breaker is open, WAITS for an in-flight
// slot when saturated (backpressure - refusing would silently drop probes
// and change module behavior), and registers one slot (released by Release).
func (h *HostLimiter) Gate(ctx context.Context, rawURL string, globalRate float64) error {
	key := hostKey(rawURL)
	h.mu.Lock()
	st := h.stateFor(key, globalRate)
	// breaker: OPEN rejects; cooldown elapsed -> HALF-OPEN (one probe)
	if !st.openedAt.IsZero() {
		if h.now().Sub(st.openedAt) < h.cfg.OpenCooldown {
			h.mu.Unlock()
			return ErrHostCircuitOpen
		}
		st.openedAt = time.Time{} // half-open: let one wave through
		st.failStreak = 0
	}
	// saturation: backpressure, not refusal (dropping probes here would
	// change scan outcomes - a refused probe is a lost finding)
	for st.inFlight >= h.cfg.MaxInFlight {
		if ctx.Err() != nil {
			h.mu.Unlock()
			return ctx.Err()
		}
		h.free.Wait()
		// re-check the breaker after waking: it may have tripped meanwhile
		if !st.openedAt.IsZero() {
			h.mu.Unlock()
			return ErrHostCircuitOpen
		}
	}
	st.inFlight++
	bucket := st.bucket
	h.mu.Unlock()

	// token wait happens OUTSIDE the limiter lock; on failure the slot MUST
	// be released back, or a cancelled ctx leaks it and later Gates jam
	if werr := bucket.Wait(ctx); werr != nil {
		h.mu.Lock()
		if st.inFlight > 0 {
			st.inFlight--
		}
		h.free.Broadcast()
		h.mu.Unlock()
		return werr
	}
	return nil
}

// Release frees one in-flight slot and records the outcome. A success
// closes the breaker; failure counts toward the fail streak.
func (h *HostLimiter) Release(rawURL string, success bool) {
	key := hostKey(rawURL)
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.hosts[key]
	if !ok {
		return
	}
	if st.inFlight > 0 {
		st.inFlight--
	}
	if success {
		st.failStreak = 0
		if !st.openedAt.IsZero() {
			st.openedAt = time.Time{} // half-open probe succeeded: close
		}
	} else {
		st.failStreak++
		if st.failStreak >= h.cfg.FailThreshold && st.openedAt.IsZero() {
			st.openedAt = h.now()
		}
	}
	h.free.Broadcast()
}

// OpenHosts reports how many breakers are currently open (diagnostics).
func (h *HostLimiter) OpenHosts() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, st := range h.hosts {
		if !st.openedAt.IsZero() {
			n++
		}
	}
	return n
}

// Test hooks (same package): tests need direct state access without
// importing anything else.
func (h *HostLimiter) stateForPublic(rawURL string, globalRate float64) *hostState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stateFor(hostKey(rawURL), globalRate)
}

func (s *hostState) SetRateForTest(r float64) {
	s.bucket.mu.Lock()
	s.bucket.rate = r
	s.bucket.mu.Unlock()
}
