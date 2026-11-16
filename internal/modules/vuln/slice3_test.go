package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestXSSURLContext pins the url-context classification: the marker
// reflected inside href= gets the javascript: breakout family and the
// finding names the url context.
func TestXSSURLContext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// raw reflection inside an href attribute
		_, _ = w.Write([]byte(`<html><body><a href="` + r.URL.Query().Get("next") + `">go</a></body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "next")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a url-context XSS finding")
	}
	if !strings.Contains(got[0].Title, "url context") {
		t.Errorf("title = %q, want url context", got[0].Title)
	}
	// url context carries the click-required prior, not the html prior
	if got[0].Confidence >= 0.85 {
		t.Errorf("url context prior should be below script/attribute, got %.2f", got[0].Confidence)
	}
}

// TestXSSTagHasURLAttr unit-checks the classifier helpers directly.
func TestXSSTagHasURLAttr(t *testing.T) {
	// href value still open when the marker follows
	if got := classifyContext(`<a href="'"()+=` + xssMarker); got != "url" {
		t.Errorf("href context = %q, want url", got)
	}
	// title attribute is a plain attribute context
	if got := classifyContext(`<p title="'"()+=` + xssMarker); got != "attribute" {
		t.Errorf("title context = %q, want attribute", got)
	}
	// script stays script
	if got := classifyContext(`<script>var x = '"()+=` + xssMarker + `;`); got != "script" {
		t.Errorf("script context = %q, want script", got)
	}
}

// TestXSSTokenParamSkipped: a brain-classified token param must not be
// probed (no requests against it).
func TestXSSTokenParamSkipped(t *testing.T) {
	probed := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("csrf") != "" {
			probed = true
		}
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "csrf")
	mc.Shared.SetBrain(&core.TargetModel{
		Target: ts.URL,
		Params: []core.ParamSem{{URL: ts.URL + "/", Name: "csrf", In: "query", Role: core.RoleToken, Prior: 0.9, Why: "token-ish name"}},
	})
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if probed {
		t.Fatal("token-role parameter was probed")
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("no findings expected, got %d", len(got))
	}
}

// TestOpenRedirectDifferential: benign internal value must stay internal
// (sane), escape value must redirect out — the differential is what the
// finding states.
func TestOpenRedirectDifferential(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		switch {
		case strings.Contains(v, "example.com"):
			w.Header().Set("Location", v)
			w.WriteHeader(302)
		case r.URL.Path == "/":
			w.Header().Set("Location", "/home") // benign: internal
			w.WriteHeader(302)
		default:
			_, _ = w.Write([]byte("<html><body>home page</body></html>")) // redirect target
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "next")
	if err := (OpenRedirect{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Description, "differential confirmed") {
		t.Errorf("description must state the differential: %q", got[0].Description)
	}
}

// TestOpenRedirectNotInputDriven: a server that redirects EVERYWHERE
// regardless of input is not input-driven — suppressed honestly.
func TestOpenRedirectNotInputDriven(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// escapes no matter what the input says
		w.Header().Set("Location", "https://rmw-redirect-check.example.com/")
		w.WriteHeader(302)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "next")
	if err := (OpenRedirect{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("not-input-driven server must not be reported, got %d findings", len(got))
	}
}

// TestSSRFBrainTargets: a redirect-role param from the brain is probed for
// server-side fetches even when its name does not match the legacy regex.
func TestSSRFBrainTargets(t *testing.T) {
	metadataProbed := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("feed_url") == "http://169.254.169.254/latest/meta-data/" {
			metadataProbed = true
			_, _ = w.Write([]byte("ami-id\nami-launch-index\ninstance-id i-12345"))
			return
		}
		_, _ = w.Write([]byte("nothing"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.SetBrain(&core.TargetModel{
		Target: ts.URL,
		Params: []core.ParamSem{{URL: ts.URL + "/", Name: "feed_url", In: "query", Role: core.RoleRedirect, Prior: 0.85, Why: "navigation target"}},
	})
	if err := (SSRF{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if !metadataProbed {
		t.Fatal("brain-selected param was not probed")
	}
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("expected the metadata SSRF finding, got %d", len(got))
	} else if !strings.Contains(got[0].Title, "SSRF") {
		t.Errorf("title = %q", got[0].Title)
	}
}
