package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestOpenRedirectServer(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("<html>home</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/login", "next")
	if err := (OpenRedirect{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an open redirect finding")
	}
	if !strings.Contains(got[0].Title, "Open redirect") || got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("title=%s verdict=%s", got[0].Title, got[0].Verdict)
	}
}

func TestOpenRedirectLocalOnly(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		// secure server: only local single-slash paths
		if next != "" && strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("<html>home</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/login", "next")
	if err := (OpenRedirect{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("allowlisted redirect must produce no findings, got %d", len(got))
	}
}

func TestCORSReflectedOrigin(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = w.Write([]byte("<html>api</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CORS{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 || !strings.Contains(got[0].Title, "arbitrary origin") {
		t.Fatalf("expected CORS finding, got %+v", got)
	}
	if got[0].Severity != core.SevHigh {
		t.Errorf("severity=%s", got[0].Severity)
	}
}

func TestCORSStrict(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Body("<html>api</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CORS{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("strict server must produce no CORS findings, got %d", len(got))
	}
}

func TestHostHeaderReflected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		_, _ = w.Write([]byte("<html><link rel=canonical href=https://" + host + "/about></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (HostHeader{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) == 0 || !strings.Contains(got[0].Title, "Host header reflected") {
		t.Fatalf("expected host header finding, got %+v", got)
	}
}

func TestCacheDeception(t *testing.T) {
	home := "<html><body><h1>Home</h1>account: balance</body></html>"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// any path returns homepage; static-looking paths get cache headers
		if strings.HasSuffix(r.URL.Path, ".css") || strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		_, _ = w.Write([]byte(home))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CacheDeception{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) == 0 || !strings.Contains(got[0].Title, "cache deception") {
		t.Fatalf("expected cache deception finding, got %+v", got)
	}
}
