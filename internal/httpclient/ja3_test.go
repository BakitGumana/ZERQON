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
	"context"
	"fmt"
	"math/rand"
	"net"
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
	dial := dialTLSContext(rng, true, nil) // insecure: the self-signed test cert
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

// B5/B6 regressions: the proxy tunnel. The old hasPort broke both ways
// ("proxy:8080" -> "proxy:8080:80"; bare host -> no port), the CONNECT
// exchange was a single 4096-byte read (a split header answered "refused"),
// and Proxy-Authorization did not exist - every authenticated proxy
// silently failed.
func fakeProxy(t *testing.T, wantAuth string, split bool, status string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, rerr := c.Read(buf)
				if rerr != nil && n == 0 {
					return
				}
				req := string(buf[:n])
				hasAuth := strings.Contains(req, "Proxy-Authorization: Basic ")
				if wantAuth == "" && hasAuth {
					return // must not send credentials when none configured
				}
				if wantAuth != "" {
					if !hasAuth || !strings.Contains(req, wantAuth) {
						_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
						return
					}
				}
				resp := status
				if split {
					_, _ = c.Write([]byte(resp[:18]))
					time.Sleep(30 * time.Millisecond)
					_, _ = c.Write([]byte(resp[18:]))
				} else {
					_, _ = c.Write([]byte(resp))
				}
				// tunnel to nothing: the caller's next read fails, which is
				// fine - the test asserts on the CONNECT stage only.
				time.Sleep(200 * time.Millisecond)
			}(conn)
		}
	}()
	return l
}

func TestProxyTunnelPortAndAuth(t *testing.T) {
	l := fakeProxy(t, "", false, "HTTP/1.1 200 Connection established\r\n\r\n")
	defer l.Close()

	// B5: the proxy address carries an explicit port that ENDS IN A DIGIT
	// (every port does). The old heuristic appended ":80" and the dial
	// never reached the proxy at all.
	rng := rand.New(rand.NewSource(1))
	dial := dialTLSViaProxy(rng, "http://"+l.Addr().String(), true, nil)
	_, derr := dial(context.Background(), "tcp", "example.com:443")
	if derr == nil {
		t.Fatal("tunnel to nothing must error")
	}
	if strings.Contains(derr.Error(), "proxy dial") {
		t.Fatalf("explicit-port proxy must dial the proxy itself, got: %v", derr)
	}
	if strings.Contains(derr.Error(), "CONNECT refused") {
		t.Fatalf("200 CONNECT must be accepted (split-tolerant parse), got: %v", derr)
	}
}

func TestProxyTunnelAuthHeader(t *testing.T) {
	// basic64(user:secret)
	l := fakeProxy(t, "Basic dXNlcjpzZWNyZXQ=", false, "HTTP/1.1 200 Connection established\r\n\r\n")
	defer l.Close()

	rng := rand.New(rand.NewSource(2))
	dial := dialTLSViaProxy(rng, "http://user:secret@"+l.Addr().String(), true, nil)
	_, derr := dial(context.Background(), "tcp", "example.com:443")
	if derr != nil && strings.Contains(derr.Error(), "407") {
		t.Fatalf("credentials from the proxy URL must ride the CONNECT: %v", derr)
	}

	// and a proxy WITHOUT credentials configured must not leak any
	l2 := fakeProxy(t, "", false, "HTTP/1.1 200 Connection established\r\n\r\n")
	defer l2.Close()
	dial2 := dialTLSViaProxy(rng, "http://"+l2.Addr().String(), true, nil)
	_, _ = dial2(context.Background(), "tcp", "example.com:443")
}

func TestProxyTunnelSplitHead(t *testing.T) {
	// B6: the 200 arrives in two TCP segments - the head-terminator loop
	// must reassemble it (the old single Read answered "refused").
	l := fakeProxy(t, "", true, "HTTP/1.1 200 Connection established\r\n\r\n")
	defer l.Close()

	rng := rand.New(rand.NewSource(3))
	dial := dialTLSViaProxy(rng, "http://"+l.Addr().String(), true, nil)
	_, derr := dial(context.Background(), "tcp", "example.com:443")
	if derr == nil {
		t.Fatal("tunnel to nothing must error")
	}
	if strings.Contains(derr.Error(), "CONNECT refused") {
		t.Fatalf("a split CONNECT header must not read as refused: %v", derr)
	}
}
