package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// TLS/JA3 fingerprint rotation (--tls-rotate). Each TLS connection picks a
// random ClientHello from the pool below, so passive fingerprinting (JA3)
// sees several different "browsers" during one scan.
//
// Constraint: rotated TLS runs over HTTP/1.1 only - the transports get a
// non-empty TLSNextProto map, which disables HTTP/2. Mixing utls with h2
// ALPN is unreliable, and JA3 rotation loses nothing on 1.1.

// tlsFingerprints is the rotating ClientHello pool.
var tlsFingerprints = []utls.ClientHelloID{
	utls.HelloChrome_Auto,
	utls.HelloFirefox_Auto,
	utls.HelloEdge_Auto,
	utls.HelloSafari_Auto,
}

// maxRaceIPs bounds how many resolved addresses get raced per connection.
const maxRaceIPs = 8

// resolveAddrs turns a host into raceable ip:port addresses. It returns nil
// when racing is unnecessary: the host is an IP literal, the lookup found a
// single address, or the lookup failed (the standard dial of addr is the
// fallback). Real targets often list a dead second A record; dialing one
// address per connection blackholed every request behind it.
func resolveAddrs(ctx context.Context, host, addr string) []string {
	if net.ParseIP(host) != nil {
		return nil
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(ips) <= 1 {
		return nil
	}
	if len(ips) > maxRaceIPs {
		ips = ips[:maxRaceIPs]
	}
	_, port, _ := net.SplitHostPort(addr)
	addrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, net.JoinHostPort(ip, port))
	}
	return addrs
}

// raceDial runs dial against every address at once and returns the first
// connection whose TLS handshake completed; the losers unwind and close
// their sockets. A dead address that accepts TCP but never answers TLS can
// no longer stall the request: a live sibling wins the race.
func raceDial(ctx context.Context, addrs []string, dial func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("httpclient: no addresses to dial")
	}
	if len(addrs) == 1 {
		return dial(ctx, addrs[0])
	}
	type result struct {
		conn net.Conn
		err  error
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(addrs))
	for _, a := range addrs {
		go func(addr string) {
			conn, err := dial(rctx, addr)
			if err != nil {
				ch <- result{err: err}
				return
			}
			select {
			case ch <- result{conn: conn}:
			case <-rctx.Done(): // another address won: drop ours
				_ = conn.Close()
			}
		}(a)
	}
	var firstErr error
	for i := 0; i < len(addrs); i++ {
		r := <-ch
		if r.conn != nil {
			cancel()
			// a handshake that finished just as we cancelled still reports
			// success: drain and close those leftovers
			go func(n int) {
				for j := 0; j < n; j++ {
					if d := <-ch; d.conn != nil {
						_ = d.conn.Close()
					}
				}
			}(len(addrs) - i - 1)
			return r.conn, nil
		}
		if firstErr == nil {
			firstErr = r.err
		}
	}
	return nil, firstErr
}

// dialPlainTLSContext races the resolved addresses on the standard TLS
// stack. Installed on direct (non-proxied, non-rotated) transports. allowH2
// controls ALPN: the default transport may upgrade to h2, the forced-1.1
// transport must not offer it.
func dialPlainTLSContext(allowH2 bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" {
			return nil, fmt.Errorf("httpclient: tls dial supports tcp only, got %s", network)
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		dial := func(ctx context.Context, a string) (net.Conn, error) {
			return plainTLSDial(ctx, a, host, false, allowH2)
		}
		addrs := resolveAddrs(ctx, host, addr)
		if addrs == nil {
			return dial(ctx, addr)
		}
		return raceDial(ctx, addrs, dial)
	}
}

func plainTLSDial(ctx context.Context, addr, host string, insecure, allowH2 bool) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: insecure}
	if allowH2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("httpclient: tls handshake: %w", err)
	}
	return conn, nil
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
		dial := func(ctx context.Context, a string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 15 * time.Second}
			raw, err := d.DialContext(ctx, "tcp", a)
			if err != nil {
				return nil, err
			}
			return utlsDialOn(ctx, raw, cfg, rng)
		}
		addrs := resolveAddrs(ctx, host, addr)
		if addrs == nil {
			return dial(ctx, addr)
		}
		return raceDial(ctx, addrs, dial)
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
			_ = conn.Close()
			return nil, err
		}
		br := make([]byte, 4096)
		n, _ := conn.Read(br)
		if !containsStatusOK(br[:n]) {
			_ = conn.Close()
			return nil, fmt.Errorf("httpclient: proxy CONNECT refused: %q", string(br[:min(n, 40)]))
		}
		host, _, err2 := net.SplitHostPort(addr)
		if err2 != nil {
			_ = conn.Close()
			return nil, err2
		}
		cfg := &utls.Config{ServerName: host, InsecureSkipVerify: insecure, NextProtos: []string{"http/1.1"}}
		return utlsDialOn(ctx, conn, cfg, rng)
	}
}

func utlsDialOn(ctx context.Context, raw net.Conn, cfg *utls.Config, rng *rand.Rand) (net.Conn, error) {
	id := pickFingerprint(rng)
	// Browser hello presets carry the browser's own ALPN - h2 included -
	// which overrides cfg.NextProtos. A front that picks h2 then answers
	// binary HTTP/2 frames to the HTTP/1.1-only rotated transports
	// ("malformed HTTP response \x00\x00\x12\x04...", seen live against
	// base44.app: the auth test used defaults and passed while the scan -
	// running with tls-rotate - failed). The rotated stack is HTTP/1.1
	// by design: build the preset SPEC, pin its ALPN to http/1.1, and
	// apply it as a custom hello - mutating the state after
	// BuildHandshakeState never reaches the wire.
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("httpclient: tls hello spec: %w", err)
	}
	alpnPinned := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
			alpnPinned = true
		}
	}
	if !alpnPinned {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
	u := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := u.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("httpclient: tls preset: %w", err)
	}
	if err := u.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("httpclient: tls handshake: %w", err)
	}
	return u, nil
}

// fpMu guards rng below: several connections can dial concurrently and
// math/rand is not safe for unsynchronized use.
var fpMu sync.Mutex

// pickFingerprint chooses a random ClientHello from the pool.
func pickFingerprint(rng *rand.Rand) utls.ClientHelloID {
	fpMu.Lock()
	defer fpMu.Unlock()
	return tlsFingerprints[rng.Intn(len(tlsFingerprints))]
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
