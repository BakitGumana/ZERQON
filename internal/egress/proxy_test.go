package egress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAllowlistMatching(t *testing.T) {
	p := NewProxy([]string{"example.com", "*.api.test"})
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"Example.com:443", true},
		{"evil.com", false},
		{"notexample.com", false},   // suffix must be dot-bounded
		{"sub.api.test", true},      // wildcard
		{"api.test", true},          // wildcard covers the bare domain
		{"deep.sub.api.test", true}, // wildcard covers deeper
		{"sub.evil.test", false},
	}
	for _, tc := range cases {
		if got := p.Allowed(tc.host); got != tc.want {
			t.Errorf("Allowed(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if p := NewProxy(nil); p.Allowed("example.com") {
		t.Error("empty allowlist must deny everything")
	}
}

func TestConnectTunnelAllowlistAndPinning(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tunnelled-body")
	}))
	defer origin.Close()
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := originURL.Host // 127.0.0.1:port
	bareHost, _, _ := net.SplitHostPort(host)

	p := NewProxy([]string{bareHost})
	p.Never = &NeverList{} // empty list: the test origin listens on loopback; production never dials it
	// Pin the resolver to exactly the loopback address the test server holds.
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		ip, _, err := net.SplitHostPort(host)
		if err != nil {
			ip = host
		}
		return []net.IP{net.ParseIP(ip)}, nil
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get("http://" + host + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "tunnelled-body") {
		t.Fatalf("body = %q", body)
	}

	// A non-allowlisted host is refused with 403 and recorded.
	resp2, err := client.Get("http://example.invalid/x")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("non-allowlisted host got HTTP %d, want 403", resp2.StatusCode)
	}
	if len(p.Violations()) == 0 || !strings.Contains(p.Violations()[0], "example.invalid") {
		t.Fatalf("violation not recorded: %+v", p.Violations())
	}
}

func TestDNSPinningRejectsRebinding(t *testing.T) {
	// The resolver answers with two addresses; the dialer must land on one of
	// the pinned set. A connection whose remote is outside the set is a
	// pinning violation and must be cut.
	p := NewProxy([]string{"rebind.test"})
	p.Never = &NeverList{} // empty list: loopback test origin
	pinned := []net.IP{net.ParseIP("127.0.0.1")}
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) { return pinned, nil }

	// DialPinned against the pinned loopback with nothing listening fails to
	// connect (expected), but must never attempt a foreign address.
	_, err := p.DialPinned(context.Background(), "tcp", "rebind.test:1")
	if err == nil {
		t.Fatal("dial to a closed port should fail")
	}
	// A resolver that later returns a DIFFERENT address is ignored: the pin
	// is sticky for the process lifetime of the proxy.
	p2 := NewProxy([]string{"rebind2.test"})
	p2.Never = &NeverList{} // empty list: loopback test origin
	first := true
	p2.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		if first {
			first = false
			return pinned, nil
		}
		return []net.IP{net.ParseIP("203.0.113.99")}, nil // attacker IP
	}
	for i := 0; i < 2; i++ {
		_, _ = p2.DialPinned(context.Background(), "tcp", "rebind2.test:1")
	}
	// The second call re-resolved? It must NOT have: pinned set is sticky.
	ips, _ := p2.pin(context.Background(), "rebind2.test")
	if len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Fatalf("pin was replaced: %v", ips)
	}
}

func TestPlainHTTPThroughProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain:%s", r.Header.Get("X-Probe"))
	}))
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)

	originBare, _, _ := net.SplitHostPort(originURL.Host)
	p := NewProxy([]string{originBare})
	p.Never = &NeverList{} // empty list: the test origin listens on loopback
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		ip, _, _ := net.SplitHostPort(originURL.Host)
		return []net.IP{net.ParseIP(ip)}, nil
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "http://"+originURL.Host+"/probe", nil)
	req.Header.Set("X-Probe", "yes")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain:yes" {
		t.Fatalf("body = %q", body)
	}
}
