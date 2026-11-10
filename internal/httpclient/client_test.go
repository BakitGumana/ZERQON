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

func testSettings(rate float64) *core.ScanSettings {
	s := core.DefaultSettings()
	s.Rate = rate
	s.Concurrency = 5
	s.Timeout = 5
	return &s
}

func TestClientBasic(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		_, _ = w.Write([]byte("hello " + r.Header.Get("User-Agent")))
	}))
	defer ts.Close()

	c, err := New(testSettings(100))
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Status != 200 || p.Body != "hello "+DefaultUA {
		t.Errorf("unexpected probe: status=%d body=%q", p.Status, p.Body)
	}
	if p.Headers.Get("X-Test") != "yes" {
		t.Errorf("headers not captured")
	}
}

func TestClientRetriesOn500(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte("recovered"))
	}))
	defer ts.Close()

	c, err := New(testSettings(100))
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Status != 200 || p.Body != "recovered" {
		t.Errorf("retry did not recover: status=%d body=%q", p.Status, p.Body)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Errorf("expected 3 calls, got %d", calls)
	}
}

func TestClientRateLimitEnforced(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()

	// 5 req/s, burst 1: 4 requests must take ≥ ~600ms (3 waits of 0.2s).
	c, err := New(testSettings(5))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 4; i++ {
		if _, err := c.Get(context.Background(), ts.URL, nil); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Errorf("rate limit not enforced: 4 requests in %v", elapsed)
	}
}

func TestClientNetworkError(t *testing.T) {
	// Port 0 / closed server: connection refused → error after retries.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.Close() // ensure nothing is listening

	c, err := New(testSettings(100))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), ts.URL, nil); err == nil {
		t.Error("expected error against closed server")
	}
}
