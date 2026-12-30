package httpclient

// C9 DNS pinning tests: the first resolution is pinned for the client's
// lifetime - later dials reuse the pinned address without re-resolving,
// so a rebinding target can never move an in-scope hostname. Enforced
// runs only; unenforced clients have a nil pinner.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

func TestDNSPinBypassesLaterResolution(t *testing.T) {
	// a real listener on 127.0.0.1, reached through a host name that does
	// NOT resolve: only the pin makes it dialable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("reached through the pin"))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	p := &dnsPinner{pins: map[string]string{
		"pinned.invalid": "127.0.0.1", // first resolution already happened
	}}
	d := &net.Dialer{Timeout: 5 * time.Second}

	conn, err := p.dial(context.Background(), d, "tcp", "pinned.invalid:"+port, nil)
	if err != nil {
		t.Fatalf("pinned host must dial the recorded address without resolving: %v", err)
	}
	conn.Close()

	// the pin is per-host: an unpinned unresolvable host still fails
	if _, err := p.dial(context.Background(), d, "tcp", "unknown.invalid:"+port, nil); err == nil {
		t.Fatal("unpinned host must not magically dial")
	}
	if _, ok := p.pins["unknown.invalid"]; ok {
		t.Error("a failed resolution must not leave a pin behind")
	}
}

func TestDNSPinNilPinnerIsPassthrough(t *testing.T) {
	// unenforced runs: nil pinner = standard dialing, untouched
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	var p *dnsPinner
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := p.dial(context.Background(), d, "tcp", srv.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatalf("nil pinner must be a passthrough: %v", err)
	}
	conn.Close()
}

func TestTransportPinningWiring(t *testing.T) {
	// settings.EnforceScope builds transports that dial through the pinner
	st := enforcedTestSettings(t)
	pins := &dnsPinner{pins: map[string]string{}}
	tr, err := newTransport(st, "", pins, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tr.DialContext == nil {
		t.Fatal("enforced transport must carry the pinning dialer")
	}
	// unenforced: no pinning dialer (stealth path untouched)
	st.EnforceScope = false
	tr2, err := newTransport(st, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = tr2
}

func enforcedTestSettings(t *testing.T) *core.ScanSettings {
	t.Helper()
	st := core.DefaultSettings()
	st.Target = "https://x.test"
	st.Rate = 100
	st.Concurrency = 2
	st.Timeout = 5
	st.MaxRedirects = 3
	st.EnforceScope = true
	return &st
}
