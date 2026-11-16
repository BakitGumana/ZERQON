package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestHeadersJSONPageSkipsPageHeaders: an API endpoint returning JSON does
// not need CSP/X-Frame-Options — flagging them was the classic medium-FP
// spam. HSTS/X-Content-Type-Options still apply to any content type.
func TestHeadersJSONPageSkipsPageHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	titles := map[string]bool{}
	for _, f := range rec.all() {
		titles[f.Title] = true
	}
	if titles["Content-Security-Policy missing"] || titles["X-Frame-Options missing"] {
		t.Error("page-only headers must not be flagged on a JSON API response")
	}
	if !titles["X-Content-Type-Options missing"] {
		t.Error("X-Content-Type-Options applies to any content type and must still be flagged")
	}
}

// TestCORSWildcardWithCredentialsIsInfo: ACAO:* with allow-credentials is
// rejected by browsers themselves — it must NOT be reported as a
// vulnerability (the old code called it critical).
func TestCORSWildcardWithCredentialsIsInfo(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("data"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CORS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("wildcard+credentials must not be a finding (browsers reject it), got %d", len(got))
	}
}

// TestCORSReflectedWithoutCredentials: reflected origin WITHOUT
// allow-credentials is medium (unauthenticated reads only), not high.
func TestCORSReflectedWithoutCredentials(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		_, _ = w.Write([]byte("data"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CORS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	// the mock reflects EVERY origin, so both the foreign and the null
	// probe report — both must be medium without credentials
	if len(got) != 2 {
		t.Fatalf("a fully reflecting server reports both probes, got %d", len(got))
	}
	for _, f := range got {
		if f.Severity != core.SevMedium {
			t.Errorf("reflected origin without credentials should be medium, got %s (%s)", f.Severity, f.Title)
		}
	}
}

// TestCSRFSearchFormSuppressed: a bare search POST form has nothing to
// forge — reporting it was noise.
func TestCSRFSearchFormSuppressed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/search"><input name="q"><input type="submit"></form></body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/")
	if err := (CSRF{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("search-form CSRF must be suppressed, got %d findings", len(got))
	}
}

// TestCSRFCredentialFormReported: a password form without a token IS a
// finding (login CSRF), low without a session, medium with one.
func TestCSRFCredentialFormReported(t *testing.T) {
	page := `<html><body><form method="post" action="/login"><input name="user"><input type="password" name="pass"><input type="submit"></form></body></html>`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer ts.Close()

	// anonymous: low
	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/")
	if err := (CSRF{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("credential form must be reported, got %d", len(got))
	}
	if got[0].Severity != core.SevLow {
		t.Errorf("no session to ride: expected low, got %s", got[0].Severity)
	}

	// with a working session: medium
	mc2, rec2 := vulnHarness(t, ts.URL)
	mc2.Shared.AddPage(ts.URL + "/")
	mc2.Shared.SetBrain(&core.TargetModel{
		Target: ts.URL,
		Auth:   core.AuthModel{LoggedIn: true, AuthTested: true, CookieNames: []string{"sess"}},
	})
	if err := (CSRF{}).Run(context.Background(), mc2); err != nil {
		t.Fatal(err)
	}
	got2 := rec2.all()
	if len(got2) != 1 || got2[0].Severity != core.SevMedium {
		t.Fatalf("with a session the credential form is medium, got %+v", got2)
	}
}

// TestSessionFlagValueNotConfused: a cookie whose VALUE contains the word
// "secure" must not count as having the Secure flag.
func TestSessionFlagValueNotConfused(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// value says "secure-token", but NO attribute section flags
		w.Header().Set("Set-Cookie", "sessionid=secure-token-abc123; Path=/")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/")
	if err := (Session{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	found := false
	for _, f := range got {
		if strings.Contains(f.Title, "missing security flags") {
			found = true
		}
	}
	if !found {
		t.Fatalf("value containing 'secure' must not satisfy the flag check, findings: %+v", got)
	}
}
