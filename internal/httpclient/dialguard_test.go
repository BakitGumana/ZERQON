package httpclient

// Dial guard regressions: every path that opens a socket must check the
// RESOLVED address, including single-address hostnames, literal IPs on
// pinned runs, and names whose first lookup fails.

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/egress"
)

func stubLookup(t *testing.T, fn func(host string) ([]string, error)) {
	t.Helper()
	old := lookupHost
	lookupHost = func(_ context.Context, host string) ([]string, error) { return fn(host) }
	t.Cleanup(func() { lookupHost = old })
}

func namedGuard(t *testing.T, host string) *egress.Guard {
	t.Helper()
	g, err := egress.NewGuard()
	if err != nil {
		t.Fatal(err)
	}
	g.TargetHost(host)
	return g
}

func TestTLSDialsGuardSingleAddressHosts(t *testing.T) {
	stubLookup(t, func(string) ([]string, error) { return []string{"169.254.169.254"}, nil })
	g := namedGuard(t, "app.example.test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for name, dial := range map[string]func(context.Context, string, string) (net.Conn, error){
		"plain":   dialPlainTLSContext(true, g),
		"rotated": dialTLSContext(rand.New(rand.NewSource(1)), false, g),
	} {
		conn, err := dial(ctx, "tcp", "app.example.test:443")
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "denied") {
			t.Errorf("%s: a single metadata address must be denied, got %v", name, err)
		}
	}
}

func TestGuardedAddrsKeepsOnlyAllowed(t *testing.T) {
	stubLookup(t, func(string) ([]string, error) {
		return []string{"169.254.169.254", "93.184.216.34"}, nil
	})
	got, err := guardedAddrs(context.Background(), namedGuard(t, "app.example.test"), "app.example.test:443")
	if err != nil || len(got) != 1 || got[0] != "93.184.216.34:443" {
		t.Fatalf("got %v err=%v", got, err)
	}
}

func TestLookupFailureNeverFallsBackToHostname(t *testing.T) {
	stubLookup(t, func(h string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	})
	g := namedGuard(t, "app.example.test")
	var dnsErr *net.DNSError
	if got, err := guardedAddrs(context.Background(), g, "app.example.test:443"); !errors.As(err, &dnsErr) {
		t.Errorf("guardedAddrs = %v, %v; want the DNS error", got, err)
	}
	if got, err := resolveAndCheck(context.Background(), g, "app.example.test"); got != "" || !errors.As(err, &dnsErr) {
		t.Errorf("resolveAndCheck = %q, %v; want the DNS error", got, err)
	}
}

func TestPinnerGuardsLiteralIP(t *testing.T) {
	p := &dnsPinner{pins: map[string]string{}}
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := p.dial(context.Background(), d, "tcp", "169.254.169.254:80", namedGuard(t, "app.example.test"))
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("a literal metadata IP must be denied on pinned runs, got %v", err)
	}
}

// The raw transport dials a checked IP but must still present the
// hostname as SNI: virtual-hosted targets answer by server name.
func TestRawTLSKeepsHostnameSNI(t *testing.T) {
	names := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- h.ServerName
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	stubLookup(t, func(string) ([]string, error) { return []string{"127.0.0.1"}, nil })
	raw := []byte("GET / HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n")
	if _, err := SendRawOneShot(context.Background(), "https://app.example.test:"+port+"/", raw, 5*time.Second, true); err != nil {
		t.Fatal(err)
	}
	if got := <-names; got != "app.example.test" {
		t.Fatalf("SNI = %q, want the hostname", got)
	}
}
