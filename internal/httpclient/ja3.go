package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"time"

	utls "github.com/refraction-networking/utls"
)

// TLS/JA3 fingerprint rotation (--tls-rotate). Each TLS connection picks a
// random ClientHello from the pool below, so passive fingerprinting (JA3)
// sees several different "browsers" during one scan.
//
// Constraint: rotated TLS runs over HTTP/1.1 only — the transports get a
// non-empty TLSNextProto map, which disables HTTP/2. Mixing utls with h2
// ALPN is unreliable, and JA3 rotation loses nothing on 1.1.

// tlsFingerprints is the rotating ClientHello pool.
var tlsFingerprints = []utls.ClientHelloID{
	utls.HelloChrome_Auto,
	utls.HelloFirefox_Auto,
	utls.HelloEdge_Auto,
	utls.HelloSafari_Auto,
}

// dialTLSContext builds a DialTLSContext that rotates fingerprints. When
// insecure is true (tests, self-signed targets) verification is skipped.
// proxied requests tunnel through CONNECT before the handshake.
func dialTLSContext(rng *rand.Rand, insecure bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" {
			return nil, fmt.Errorf("httpclient: tls-rotate supports tcp only, got %s", network)
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		cfg := &utls.Config{ServerName: host, InsecureSkipVerify: insecure, NextProtos: []string{"http/1.1"}}
		conn, err := utlsDial(ctx, addr, cfg, rng)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
}

// dialTLSViaProxy tunnels through an HTTP proxy with CONNECT, then wraps
// the tunnel in a rotating utls connection.
func dialTLSViaProxy(rng *rand.Rand, proxyURL string, insecure bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		pu, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		proxyAddr := pu.Host
		if !hasPort(proxyAddr) {
			if pu.Scheme == "https" {
				proxyAddr += ":443"
			} else {
				proxyAddr += ":80"
			}
		}
		d := &net.Dialer{Timeout: 15 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("httpclient: proxy dial: %w", err)
		}
		// CONNECT host:port HTTP/1.1
		req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			conn.Close()
			return nil, err
		}
		br := make([]byte, 4096)
		n, _ := conn.Read(br)
		if !containsStatusOK(br[:n]) {
			conn.Close()
			return nil, fmt.Errorf("httpclient: proxy CONNECT refused: %q", string(br[:min(n, 40)]))
		}
		host, _, err2 := net.SplitHostPort(addr)
		if err2 != nil {
			conn.Close()
			return nil, err2
		}
		cfg := &utls.Config{ServerName: host, InsecureSkipVerify: insecure, NextProtos: []string{"http/1.1"}}
		return utlsDialOn(conn, addr, cfg, rng)
	}
}

func utlsDial(ctx context.Context, addr string, cfg *utls.Config, rng *rand.Rand) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return utlsDialOn(raw, addr, cfg, rng)
}

func utlsDialOn(raw net.Conn, addr string, cfg *utls.Config, rng *rand.Rand) (net.Conn, error) {
	u := utls.UClient(raw, cfg, tlsFingerprints[rng.Intn(len(tlsFingerprints))])
	if err := u.HandshakeContext(context.Background()); err != nil {
		raw.Close()
		return nil, fmt.Errorf("httpclient: tls handshake: %w", err)
	}
	return u, nil
}

// applyTLSRotate force-enables HTTP/1.1 and installs the rotating dialer on
// a transport. Used for both the direct and proxied cases.
func applyTLSRotate(t *http.Transport, rng *rand.Rand, insecure bool) {
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{} // HTTP/1.1 only
	t.DialTLSContext = dialTLSContext(rng, insecure)
}

// applyTLSRotateProxy installs a CONNECT-tunneling rotating dialer.
func applyTLSRotateProxy(t *http.Transport, proxyURL string, rng *rand.Rand, insecure bool) {
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	t.DialTLSContext = dialTLSViaProxy(rng, proxyURL, insecure)
}

func hasPort(host string) bool {
	return len(host) > 0 && (host[len(host)-1] < '0' || host[len(host)-1] > '9')
}

func containsStatusOK(b []byte) bool {
	s := string(b)
	return len(s) >= 12 && (s[9:12] == "200" || s[9:12] == "20")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
