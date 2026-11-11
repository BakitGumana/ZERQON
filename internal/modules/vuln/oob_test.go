package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/oob"
)

// TestHTTPOOBFinding verifies the full flow: canary injected into a param,
// callback simulated against the listener, finding produced.
func TestHTTPOOBFinding(t *testing.T) {
	l := oob.New("127.0.0.1:0")
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	listenAddr := l.Addr()

	var gotParam string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotParam = r.URL.Query().Get("url")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	s := core.DefaultSettings()
	s.Target = ts.URL
	s.OOBDomain = "canary.test"
	s.Rate = 1000
	mc, rec := vulnHarnessWithOOB(t, &s, l)
	mc.Shared.AddParams(ts.URL+"/", "url")

	m := HTTPOOB{Wait: 1 * time.Second}
	done := make(chan struct{})
	go func() {
		_ = m.Run(context.Background(), mc)
		close(done)
	}()

	// wait until the module injects the canary, then simulate the callback
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(gotParam, ".canary.test/") {
			id := gotParam[strings.Index(gotParam, "//")+2 : strings.Index(gotParam, ".canary")]
			http.Get("http://" + listenAddr + "/" + id)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	<-done

	if !strings.Contains(gotParam, ".canary.test/") {
		t.Fatalf("canary URL should have been injected, got %q", gotParam)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an OOB finding after the simulated callback")
	}
	if !strings.Contains(got[0].Title, "Out-of-band") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestHTTPOOBSkipsWithoutDomain verifies the honest skip.
func TestHTTPOOBSkipsWithoutDomain(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	s := core.DefaultSettings()
	s.Target = ts.URL
	s.Rate = 1000
	mc, rec := vulnHarnessWithSettings(t, &s)
	mc.Shared.AddParams(ts.URL+"/", "url")
	if err := (HTTPOOB{Wait: 100 * time.Millisecond}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("no oob domain: module must skip, got %d findings", len(got))
	}
}

// TestDNSOOBFinding verifies the Host-header canary flow.
func TestDNSOOBFinding(t *testing.T) {
	l := oob.New("127.0.0.1:0")
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	listenAddr := l.Addr()

	var gotHost string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	s := core.DefaultSettings()
	s.Target = ts.URL
	s.OOBDomain = "canary.test"
	s.Rate = 1000
	mc, rec := vulnHarnessWithOOB(t, &s, l)
	mc.Shared.AddJS(ts.URL + "/") // marker so Pages() has the root

	m := DNSOOB{Wait: 1 * time.Second}
	done := make(chan struct{})
	go func() {
		_ = m.Run(context.Background(), mc)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.HasSuffix(gotHost, ".canary.test") {
			id := strings.TrimSuffix(gotHost, ".canary.test")
			http.Get("http://" + listenAddr + "/" + id)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	<-done

	if !strings.HasSuffix(gotHost, ".canary.test") {
		t.Fatalf("Host header canary should have been injected, got %q", gotHost)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a DNS OOB finding after the simulated callback")
	}
}
