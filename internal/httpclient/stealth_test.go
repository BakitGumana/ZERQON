package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// recorder captures per-request headers so tests can assert rotation.
type recorder struct {
	mu       sync.Mutex
	uas      map[string]int
	referers map[string]int
	noise    map[string]int
}

func (r *recorder) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.uas[req.Header.Get("User-Agent")]++
		r.referers[req.Header.Get("Referer")]++
		r.noise["sec-ch-ua"] += len(req.Header.Get("sec-ch-ua"))
		r.noise["Accept-Language"] += len(req.Header.Get("Accept-Language"))
		r.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

func newRecorder() *recorder {
	return &recorder{uas: map[string]int{}, referers: map[string]int{}, noise: map[string]int{}}
}

func fastSettings(mutate func(*core.ScanSettings)) *core.ScanSettings {
	s := core.DefaultSettings()
	s.Rate = 1000 // no waiting in tests
	s.Jitter = 0
	mutate(&s)
	return &s
}

func TestRotateUAPerRequest(t *testing.T) {
	rec := newRecorder()
	ts := httptest.NewServer(rec.handler())
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.RotateUA = true }))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := c.Get(context.Background(), ts.URL, nil); err != nil {
			t.Fatal(err)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.uas) < 2 {
		t.Errorf("rotate-ua should produce several UAs, got %d", len(rec.uas))
	}
}

func TestNoiseHeadersAndReferer(t *testing.T) {
	rec := newRecorder()
	ts := httptest.NewServer(rec.handler())
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) {
		s.RandomizeHeaders = true
		s.RotateReferer = true
	}))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := c.Get(context.Background(), ts.URL, nil); err != nil {
			t.Fatal(err)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.noise["sec-ch-ua"] == 0 || rec.noise["Accept-Language"] == 0 {
		t.Errorf("randomize-headers should inject noise headers: %v", rec.noise)
	}
	hasSearch := false
	for _, r := range []string{"https://www.google.com/", "https://www.bing.com/", "https://duckduckgo.com/"} {
		if rec.referers[r] > 0 {
			hasSearch = true
		}
	}
	if !hasSearch {
		t.Errorf("rotate-referer should produce search referers, got %v", rec.referers)
	}
}

func TestAutoBackoffRecovers(t *testing.T) {
	var count int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&count, 1) <= 2 {
			w.WriteHeader(429)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.AutoBackoff = true }))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("auto-backoff should recover after 429s: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected eventual 200, got %d", resp.Status)
	}
	if got := atomic.LoadInt32(&count); got < 3 {
		t.Fatalf("expected >=3 attempts, got %d", got)
	}
	if c.bucket.Rate() >= 1000 {
		t.Errorf("bucket rate should be reduced after backoff, got %f", c.bucket.Rate())
	}
}

func TestCaptchaActions(t *testing.T) {
	page := "<html>Please complete the reCAPTCHA challenge</html>"

	// abort: error surfaced
	c, err := New(fastSettings(func(s *core.ScanSettings) { s.CaptchaAction = "abort" }))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer ts.Close()
	if _, err := c.Get(context.Background(), ts.URL, nil); err == nil {
		t.Error("captcha-action=abort should fail the request")
	}

	// skip: response returned as-is (modules/verification judge it)
	c2, err := New(fastSettings(func(s *core.ScanSettings) { s.CaptchaAction = "skip" }))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c2.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("captcha-action=skip should return the response: %v", err)
	}
	if resp.Status == 0 {
		t.Error("expected a usable probe")
	}
}

func TestProxyPoolBadURL(t *testing.T) {
	if _, err := New(fastSettings(func(s *core.ScanSettings) {
		s.ProxyPool = []string{":://not a proxy"}
	})); err == nil {
		t.Error("bad proxy URL must fail client construction")
	}
}

func TestWAFEvasionPreset(t *testing.T) {
	s := core.DefaultSettings()
	s.WAFEvasion = true
	c, err := New(&s)
	if err != nil {
		t.Fatal(err)
	}
	if !c.st.RandomizeHeaders || !c.st.RotateReferer || !c.st.HumanTiming || !c.st.AutoBackoff || !c.st.RotateUA {
		t.Error("waf-evasion preset should enable all client techniques")
	}
	if c.bucket.Rate() <= 0 {
		t.Error("preset should keep a positive rate")
	}
}
