package vuln

// v4 E1 (H-87): jwt_deep tests - structural key-location findings and the
// active alg=none acceptance differential.
//
// The discovery regex (auth.go's, reused) requires all three token parts to
// start with "eyJ" (base64 of '{"'), so test signatures are crafted to
// begin with it as real base64 signatures often do.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// kindOf reads the candidate Kind from the finding's request evidence
// metadata (the findings table keeps module+title+fingerprint).
func kindOf(f *core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind == "request" && ev.Metadata != nil {
			if k := ev.Metadata["kind"]; k != "" {
				return k
			}
		}
	}
	return ""
}

const fakeSig = "eyJzaWduYXR1cmVfcGxhY2Vob2xkZXJfOWFiY2RlZg"

func TestJWTDeepStructuralKidPath(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"../../etc/keys/auth"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","exp":9999999999}`))
	tok := hdr + "." + claims + "." + fakeSig

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>token: ` + tok + `</html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (JWTDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "jwt-kid-pathlike" {
			found = true
		}
	}
	if !found {
		t.Fatalf("jwt-kid-pathlike finding missing, got %d findings", len(rec.all()))
	}
}

func TestJWTDeepKeyLocationHeader(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","jku":"http://attacker.test/jwks.json"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","exp":9999999999}`))
	tok := hdr + "." + claims + "." + fakeSig

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`token: ` + tok))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (JWTDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "jwt-key-location" {
			found = true
		}
	}
	if !found {
		t.Fatal("jwt-key-location finding missing")
	}
}

func TestJWTDeepForgedNoneAccepted(t *testing.T) {
	// the vulnerable app: /profile is auth-gated, but its signature check is
	// broken (accepts alg=none and any signature). A just-issued token rides
	// the 401's Set-Cookie (as a login redirect would) where the module
	// discovers it.
	goodClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","exp":9999999999}`))
	tok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + goodClaims + "." + fakeSig
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.Header().Set("Set-Cookie", "session="+tok+"; Path=/")
			w.WriteHeader(401)
			// the token also appears in the response body (a SPA's bootstrap
			// payload would) so discovery does not depend on header capture
			_, _ = w.Write([]byte(`{"error":"unauthorized","bootstrap_token":"` + tok + `"}`))
			return
		}
		parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
		if len(parts) != 3 {
			w.WriteHeader(401)
			return
		}
		// THE BUG: alg read from the token; alg=none skips the signature
		// check entirely, and any non-empty signature passes for HS256
		var h struct {
			Alg string `json:"alg"`
		}
		if hb, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
			_ = json.Unmarshal(hb, &h)
		}
		if h.Alg == "none" || (h.Alg == "HS256" && parts[2] != "") {
			_, _ = w.Write([]byte(`{"profile":"admin"}`))
			return
		}
		w.WriteHeader(401)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL+"/profile")
	if err := (JWTDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	var verdict core.Verdict
	for _, f := range rec.all() {
		if kindOf(f) == "jwt-none-accepted" {
			found = true
			verdict = f.Verdict
		}
	}
	if !found {
		t.Fatalf("jwt-none-accepted finding missing, got %d findings", len(rec.all()))
	}
	if verdict != core.VerdictVulnerable {
		t.Fatalf("verdict = %v, want vulnerable (differential-verified)", verdict)
	}
}

func TestJWTDeepPublicEndpointSkipped(t *testing.T) {
	tok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","exp":9999999999}`)) + "." + fakeSig
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// public endpoint: answers 200 with or without credentials
		_, _ = w.Write([]byte(`token: ` + tok))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (JWTDeep{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if kindOf(f) == "jwt-none-accepted" {
			t.Fatal("acceptance finding on a public endpoint proves nothing - must be skipped")
		}
	}
}
