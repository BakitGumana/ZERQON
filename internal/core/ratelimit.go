package core

import (
	"context"
	"math/rand"
	"strconv"
	"sync"
	"time"
)

// TokenBucket is a shared rate limiter. Every HTTP request acquires one
// token before it leaves — this is what keeps scans slow and polite.
type TokenBucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	max    int
	tokens float64
	last   time.Time
	rng    *rand.Rand
	jitter time.Duration // max extra wait added after each acquire
}

// NewTokenBucket creates a rate limiter allowing `rate` requests/second,
// with up to `burst` requests allowed at once.
func NewTokenBucket(rate float64, burst int, jitter time.Duration) *TokenBucket {
	if burst <= 0 {
		burst = 1
	}
	return &TokenBucket{
		rate:   rate,
		max:    burst,
		tokens: float64(burst),
		last:   time.Now(),
		rng:    rand.New(rand.NewSource(time.Now().UnixNano())),
		jitter: jitter,
	}
}

// Wait acquires one token, blocking until it is available (or ctx ends).
func (b *TokenBucket) Wait(ctx context.Context) error {
	for {
		b.mu.Lock()
		now := time.Now()
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > float64(b.max) {
			b.tokens = float64(b.max)
		}
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			wait := time.Duration(0)
			if b.jitter > 0 {
				wait = time.Duration(b.rng.Int63n(int64(b.jitter)))
			}
			b.mu.Unlock()
			if wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
		// time until the next token
		need := (1 - b.tokens) / b.rate
		b.mu.Unlock()
		select {
		case <-time.After(time.Duration(need * float64(time.Second))):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Reduce lowers the rate (auto-backoff). The rate never drops below 0.5/s
// so a scan always makes progress.
func (b *TokenBucket) Reduce(factor float64) {
	if factor <= 0 || factor >= 1 {
		factor = 0.5
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rate *= factor
	if b.rate < 0.5 {
		b.rate = 0.5
	}
}

// Rate returns the current rate (for tests and diagnostics).
func (b *TokenBucket) Rate() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rate
}

// Fingerprint builds a stable string hash input for a candidate finding.
// Used for cross-scan dedup and triage memory. Deterministic on purpose:
// the same issue found in two scans must yield the same fingerprint.
func FingerprintInput(module, asset, kind string) string {
	return module + "|" + asset + "|" + kind
}

// itoa is a tiny helper for metadata formatting.
func itoa(i int) string { return strconv.Itoa(i) }
