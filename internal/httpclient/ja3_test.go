package httpclient

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestTLSRotateHandshakes verifies utls fingerprint rotation completes real
// TLS handshakes and requests succeed end to end (insecure variant, because
// the httptest certificate is self-signed).
func TestTLSRotateHandshakes(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("expected TLS connection")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	c, err := New(fastSettings(func(s *core.ScanSettings) { s.TLSRotate = true }))
	if err != nil {
		t.Fatal(err)
	}
	// swap in the insecure dialer for the self-signed test certificate
	for _, e := range c.entries {
		insecure := dialTLSContext(c.rng, true)
		for _, cl := range []*http.Client{e.hc, e.hc11, e.hcnr, e.hcnr11} {
			if tr, ok := cl.Transport.(*http.Transport); ok {
				tr.DialTLSContext = insecure
			}
		}
	}

	for i := 0; i < 8; i++ {
		resp, err := c.Get(context.Background(), ts.URL, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if resp.Status != 200 {
			t.Fatalf("request %d: status %d", i, resp.Status)
		}
	}
}

// TestTLSFingerprintPoolIsVaried guards against a single-fingerprint pool.
func TestTLSFingerprintPoolIsVaried(t *testing.T) {
	seen := map[string]bool{}
	for _, fp := range tlsFingerprints {
		seen[string(fp.Client)] = true
	}
	if len(seen) < 3 {
		t.Errorf("fingerprint pool too uniform: %d distinct", len(seen))
	}
	_ = rand.Int // keep crypto/rand referenced for future helpers
}
