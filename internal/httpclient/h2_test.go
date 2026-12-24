package httpclient

// HTTP/2 negotiation regression test: the transport's custom dial OFFERS h2
// in ALPN, but a custom DialTLSContext silently disables Go's automatic
// HTTP/2 - without ForceAttemptHTTP2 a server that picks h2 answers with
// binary HTTP/2 frames the HTTP/1.1 loop reads as "malformed HTTP response
// \x00\x00\x12\x04..." (seen live against a base44-hosted SPA).

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// insecureTLSDial mirrors plainTLSDial but skips verification, so it can
// dial the test server's self-signed certificate.
func insecureTLSDial(allowH2 bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		d := &net.Dialer{Timeout: 15 * time.Second}
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true} // test-only: self-signed server cert
		if allowH2 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		return conn, nil
	}
}

func TestH2ALPNNegotiation(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello over h2")
	}))
	srv.EnableHTTP2 = true // server offers ALPN h2 and prefers it
	srv.StartTLS()
	defer srv.Close()

	mk := func(forceH2 bool) *http.Client {
		tr := &http.Transport{DialTLSContext: insecureTLSDial(true)}
		if forceH2 {
			tr.ForceAttemptHTTP2 = true
		}
		return &http.Client{Transport: tr, Timeout: 15 * time.Second}
	}

	// the fixed configuration: h2 offered AND supported - the negotiated
	// protocol must actually be HTTP/2
	resp, err := mk(true).Get(srv.URL)
	if err != nil {
		t.Fatalf("h2-capable transport failed: %v", err)
	}
	body := make([]byte, 64)
	n, _ := resp.Body.Read(body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("negotiated %q, want HTTP/2 (ForceAttemptHTTP2 must back the ALPN offer)", resp.Proto)
	}
	if string(body[:n]) != "hello over h2" {
		t.Errorf("body %q", string(body[:n]))
	}

	// the pre-fix configuration: h2 offered but transport HTTP/1.1-only -
	// must fail (this is the malformed-HTTP-response bug; if this ever
	// succeeds, the test server stopped preferring h2 and the guard is void)
	_, err = mk(false).Get(srv.URL)
	if err == nil {
		t.Error("h1-only transport with an h2 ALPN offer should fail against an h2-preferring server (pre-fix reproduction)")
	}
}
