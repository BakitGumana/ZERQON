package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestXSSReflected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		_, _ = w.Write([]byte("<html><body>Results for: " + q + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/search", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an XSS finding")
	}
	if !strings.Contains(got[0].Title, "Reflected XSS") {
		t.Errorf("title=%s", got[0].Title)
	}
	// Pipeline verified reproducibility: must not be inconclusive.
	if got[0].Verdict == core.VerdictInconclusive {
		t.Errorf("stable reflection should not be inconclusive (conf %.2f)", got[0].Confidence)
	}
}

func TestXSSEscapedOutput(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		esc := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(q)
		_, _ = w.Write([]byte("<html><body>Results for: " + esc + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/search", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("escaped output must produce no findings, got %d", len(got))
	}
}

func TestSSRFMetadata(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.Contains(u, "169.254.169.254") {
			_, _ = w.Write([]byte("ami-id\nami-launch-id\ninstance-id i-12345"))
			return
		}
		_, _ = w.Write([]byte("normal page"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/fetch", "url")
	if err := (SSRF{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 || got[0].Verdict != core.VerdictVulnerable {
		t.Fatalf("expected SSRF finding, got %+v", got)
	}
}

func TestIDORSuspected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_, _ = w.Write([]byte("<html><body><h1>Account " + id + "</h1><p>Balance " + id + "000 USD, email user" + id + "@x.test</p></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/api/users", "id")
	if err := (IDOR{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 IDOR finding, got %d", len(got))
	}
	if got[0].Verdict != core.VerdictSuspected && got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("IDOR without auth context should be suspected, got %s", got[0].Verdict)
	}
}

func TestAuthWeakJWTSecret(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Set-Cookie", "token="+hs256Token("secret")+"; Path=/")
		w.Body("<html>app</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Auth{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 || !strings.Contains(got[0].Title, "weak secret") {
		t.Fatalf("expected weak-secret JWT finding, got %+v", got)
	}
	if got[0].Severity != core.SevCritical {
		t.Errorf("severity=%s", got[0].Severity)
	}
}

func TestAuthStrongJWT(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Set-Cookie", "token="+hs256Token("8f3b6c1d9e2a4f7b0c5d8e1a4b7c0d3f")+"; Path=/")
		w.Body("<html>app</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Auth{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("strong random secret must produce no findings, got %d", len(got))
	}
}
