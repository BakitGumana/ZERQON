package httpclient

// TLS-rotate ALPN regression: the browser hello presets (Chrome/Firefox/
// Edge/Safari) carry the browser's own ALPN - h2 included - which
// overrides the configured NextProtos. A front that picks h2 then answers
// binary HTTP/2 frames to the HTTP/1.1-only rotated transports ("malformed
// HTTP response \x00\x00\x12\x04...", seen live against base44.app: the
// auth test used default settings and passed while the scan - running with
// tls-rotate - failed). With the pinned ALPN the request must complete
// over HTTP/1.1; without it the transport breaks outright.

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTLSRotateAgainstH2PreferringFront(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok over "+r.Proto)
	}))
	srv.EnableHTTP2 = true // the front offers ALPN h2 and prefers it
	srv.StartTLS()
	defer srv.Close()

	// the ROTATED client (utls presets, pinned http/1.1 ALPN) pointed at
	// the h2-preferring front, through the transport shape a scan uses
	rng := rand.New(rand.NewSource(1))
	dial := dialTLSContext(rng, true) // insecure: the self-signed test cert
	client := &http.Client{
		Transport: &http.Transport{DialTLSContext: dial},
		Timeout:   15 * time.Second,
	}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request over the rotated transport failed: %v", err)
	}
	defer resp.Body.Close()
	body := make([]byte, 64)
	n, _ := resp.Body.Read(body)
	if resp.ProtoMajor != 1 {
		t.Errorf("negotiated HTTP/%d - rotated TLS must complete over HTTP/1.1", resp.ProtoMajor)
	}
	if !strings.Contains(string(body[:n]), "ok over HTTP/1.1") {
		t.Errorf("body: %q", string(body[:n]))
	}
}
