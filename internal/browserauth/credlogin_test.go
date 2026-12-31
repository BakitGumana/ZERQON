package browserauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// stubAnalyzer is a scripted FormAnalyzer for tests.
type stubAnalyzer struct {
	ff   *FormFields
	err  error
	dom  string // captured: the DOM it was handed
	page string // captured: the page URL it was handed
}

func (s *stubAnalyzer) AnalyzeLoginForm(_ context.Context, pageURL, formDOM string) (*FormFields, error) {
	s.page, s.dom = pageURL, formDOM
	return s.ff, s.err
}

func TestCredentialedLoginNeedsCredentials(t *testing.T) {
	_, err := CredentialedLogin(context.Background(), CredLoginOptions{Target: "https://t.example", Username: "", Password: "x"})
	if err == nil || !strings.Contains(err.Error(), "username and a password") {
		t.Fatalf("want credential error, got %v", err)
	}
}

func TestResolveLoginSelectorsExplicitWins(t *testing.T) {
	// Explicit selectors short-circuit before any browser/model use, so a
	// background context is fine and the analyzer is never consulted.
	an := &stubAnalyzer{ff: &FormFields{SimpleForm: true, UsernameSelector: "#model", PasswordSelector: "#model"}}
	u, p, s, err := resolveLoginSelectors(context.Background(), context.Background(), "https://t.example/login", CredLoginOptions{
		Analyzer: an, UsernameSelector: "#u", PasswordSelector: "#p", SubmitSelector: "#go",
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if u != "#u" || p != "#p" || s != "#go" {
		t.Fatalf("explicit selectors not used: %q %q %q", u, p, s)
	}
	if an.dom != "" {
		t.Fatalf("analyzer must not be called when selectors are explicit")
	}
}

func TestResolveLoginSelectorsNoAnalyzerNoSelectors(t *testing.T) {
	_, _, _, err := resolveLoginSelectors(context.Background(), context.Background(), "https://t.example/login", CredLoginOptions{})
	if err == nil || !strings.Contains(err.Error(), "no login-form analyzer") {
		t.Fatalf("want missing-analyzer error, got %v", err)
	}
}

// --- live browser tests (opt-in, like the manual-capture live tests) ---

// loginSite serves a trivial username/password form that sets a session
// cookie when the credentials match, so a credentialed login can be driven
// end to end.
func loginSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err == nil && r.FormValue("user") == "alice" && r.FormValue("pass") == "s3cret" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
				http.Redirect(w, r, "/home", http.StatusFound)
				return
			}
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `<!doctype html><form method="post" action="/login">
<input id="user" name="user"><input id="pass" name="pass" type="password">
<button id="go" type="submit">Log in</button></form>`)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "home") })
	return httptest.NewServer(mux)
}

func TestLiveCredentialedLoginHarvestsSession(t *testing.T) {
	liveOnly(t)
	srv := loginSite(t)
	defer srv.Close()
	an := &stubAnalyzer{ff: &FormFields{SimpleForm: true, UsernameSelector: "#user", PasswordSelector: "#pass", SubmitSelector: "#go"}}
	res, err := CredentialedLogin(context.Background(), CredLoginOptions{
		Target: srv.URL, LoginURL: srv.URL + "/login", Username: "alice", Password: "s3cret", Analyzer: an,
	})
	if err != nil {
		t.Fatalf("CredentialedLogin: %v", err)
	}
	if !strings.Contains(res.CookieHeader, "session=ok") {
		t.Fatalf("session cookie not harvested: %q", res.CookieHeader)
	}
	// The analyzer saw the real form DOM.
	if !strings.Contains(an.dom, `type="password"`) {
		t.Fatalf("analyzer was not handed the form DOM: %q", an.dom)
	}
}

func TestLiveCredentialedLoginSSOFallsBackToManual(t *testing.T) {
	liveOnly(t)
	srv := loginSite(t)
	defer srv.Close()
	// The analyzer reports it is not a simple form (SSO) -> ErrNeedsManual.
	an := &stubAnalyzer{ff: &FormFields{SimpleForm: false, Reason: "sign-in is through Google"}}
	_, err := CredentialedLogin(context.Background(), CredLoginOptions{
		Target: srv.URL, LoginURL: srv.URL + "/login", Username: "alice", Password: "s3cret", Analyzer: an,
	})
	if !errors.Is(err, ErrNeedsManual) {
		t.Fatalf("want ErrNeedsManual, got %v", err)
	}
}

func TestLiveCredentialedLoginWrongCredsFails(t *testing.T) {
	liveOnly(t)
	srv := loginSite(t)
	defer srv.Close()
	an := &stubAnalyzer{ff: &FormFields{SimpleForm: true, UsernameSelector: "#user", PasswordSelector: "#pass", SubmitSelector: "#go"}}
	_, err := CredentialedLogin(context.Background(), CredLoginOptions{
		Target: srv.URL, LoginURL: srv.URL + "/login", Username: "alice", Password: "wrong", Analyzer: an,
	})
	if err == nil || !strings.Contains(err.Error(), "no session cookie") {
		t.Fatalf("want no-session-cookie error on bad creds, got %v", err)
	}
}
