package core

import (
	"context"
	"testing"
	"time"
)

func TestTokenBucketRateLimits(t *testing.T) {
	// 100 req/s bucket: 10 requests should take < 200ms (burst covers them).
	b := NewTokenBucket(100, 10, 0)
	start := time.Now()
	for i := 0; i < 10; i++ {
		if err := b.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("burst within bucket took too long: %v", elapsed)
	}

	// 1 req/s: the 11th token should force a ~1s wait after the burst of 10.
	slow := NewTokenBucket(1, 1, 0)
	if err := slow.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if err := slow.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("second token came too fast for 1 req/s: %v", elapsed)
	}
}

func TestTokenBucketContextCancel(t *testing.T) {
	b := NewTokenBucket(0.01, 1, 0)
	_ = b.Wait(context.Background()) // drain burst
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := b.Wait(ctx); err == nil {
		t.Error("expected context error on tiny budget")
	}
}
