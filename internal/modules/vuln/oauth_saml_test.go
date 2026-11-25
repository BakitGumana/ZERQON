package vuln

// v4 G2: oauth + saml tests.

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestOAuthRedirectURISwap(t *testing.T) {
	// the vulnerable provider: ANY redirect_uri is honored for the
	// public client_id the front-end carries
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/.well-known/"):
			w.WriteHeader(404)
		case strings.HasPrefix(r.URL.Path, "/oauth/authorize"):
			http.Redirect(w, r, "https://evil-rmw.example.com/cb?code=SECRET", http.StatusFound)
		default:
			_, _ = w.Write([]byte(`<html>client_id=public-app-12345 <a href="/oauth/authorize">login</a></html>`))
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (OAuthTester{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "oauth-open-redirector" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("oauth-open-redirector finding missing, got %d findings", len(rec.all()))
	}
}

func TestOAuthValidatedRedirectClean(t *testing.T) {
	// hardened provider: rejects the attacker redirect_uri with an error page
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oauth/authorize") {
			_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
			return
		}
		_, _ = w.Write([]byte(`<html>login</html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (OAuthTester{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "oauth-open-redirector" {
			t.Fatal("redirect_uri validated - must not fire")
		}
	}
}

func TestSAMLUnsignedAccepted(t *testing.T) {
	// the vulnerable ACS: malformed input rejected, unsigned XML accepted
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(body, "SAMLResponse="))
		if err != nil || !strings.Contains(string(decoded), "<samlp:Response") {
			w.WriteHeader(400)
			_, _ = w.Write([]byte("invalid SAMLResponse"))
			return
		}
		// THE BUG: no signature verification at all
		_, _ = w.Write([]byte(`<html>welcome admin</html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (SAMLTester{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "saml-unsigned-accepted" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("saml-unsigned-accepted finding missing, got %d findings", len(rec.all()))
	}
}

func TestSAMLValidatorPresentClean(t *testing.T) {
	// hardened ACS: unsigned XML also rejected (signature required)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte("signature validation failed"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (SAMLTester{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "saml-unsigned-accepted" {
			t.Fatal("unsigned rejected like malformed - validator present, must not fire")
		}
	}
}
