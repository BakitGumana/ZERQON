package httpclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTaskTransportReachesOnlyNamedPrivateHosts(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	t.Setenv("ZERQON_EGRESS_DENY", "off.test, *.off.test, 10.9.0.0/16")
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	stubAll(t)

	cases := []struct {
		name  string
		tg    TaskGuard
		host  string
		reach bool
	}{
		{"target", TaskGuard{Named: []string{"app.test"}}, "app.test", true},
		{"second scoped host", TaskGuard{Named: []string{"app.test", "db.test"}}, "db.test", true},
		{"scoped range", TaskGuard{Named: []string{"app.test", "127.0.0.0/24"}}, "127.0.0.1", true},
		{"scoped wildcard", TaskGuard{Named: []string{"*.corp.test"}}, "a.corp.test", true},
		{"dead first address", TaskGuard{Named: []string{"dual.test"}}, "dual.test", true},
		{"chat", TaskGuard{AnyHost: true}, "anything.test", true},
		{"derived host", TaskGuard{Named: []string{"app.test"}}, "evil.test", false},
		{"lookalike suffix", TaskGuard{Named: []string{"*.corp.test"}}, "evilcorp.test", false},
		{"name resolving into a scoped range", TaskGuard{Named: []string{"127.0.0.0/24"}}, "evil.test", false},
		{"nothing named, first host", TaskGuard{}, "first.test", false},
		{"deny rule beats target", TaskGuard{Named: []string{"off.test"}}, "off.test", false},
		{"deny rule beats chat", TaskGuard{AnyHost: true}, "a.off.test", false},
		{"target resolving into a denied range", TaskGuard{Named: []string{"ranged.test"}}, "ranged.test", false},
		{"chat, metadata", TaskGuard{AnyHost: true}, "169.254.169.254", false},
		{"target resolving to metadata", TaskGuard{Named: []string{"meta.test"}}, "meta.test", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			denied := 0
			c.tg.OnDeny = func(string, string, error) { denied++ }
			tr, err := NewTaskTransport(c.tg)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			before := hits.Load()
			resp, err := (&http.Client{Transport: tr}).Get("http://" + c.host + port)
			if err == nil {
				_ = resp.Body.Close()
			}
			if got := hits.Load() - before; (got == 1) != c.reach {
				t.Fatalf("server hits = %d, want reach=%v (err %v)", got, c.reach, err)
			}
			if c.reach == (denied > 0) {
				t.Fatalf("denials reported = %d, want reach=%v", denied, c.reach)
			}
		})
	}
}

func stubAll(t *testing.T) {
	t.Helper()
	stubLookup(t, func(host string) ([]string, error) {
		switch host {
		case "meta.test":
			return []string{"169.254.169.254"}, nil
		case "ranged.test":
			return []string{"10.9.0.1"}, nil
		case "dual.test":
			return []string{"::1", "127.0.0.1"}, nil // the fixture listens on IPv4 only
		}
		return []string{"127.0.0.1"}, nil
	})
}
