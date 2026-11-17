package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestCVEKnownExploited: PHP 5.x must surface CVE-2019-11043 (CISA KEV)
// at high severity, not the old generic EOL medium.
func TestCVEKnownExploited(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/5.6.40")
		w.Write([]byte("<html>legacy app</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CVE{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a version finding")
	}
	f := got[0]
	if !strings.Contains(f.Title, "CVE-2019-11043") {
		t.Errorf("title should name the KEV CVE: %q", f.Title)
	}
	if f.Severity != core.SevHigh {
		t.Errorf("KEV vulnerability should be high, got %s", f.Severity)
	}
	if !strings.Contains(f.Description, "KNOWN-EXPLOITED") {
		t.Errorf("description should state KEV status: %q", f.Description)
	}
}

// TestCVENonVulnerableVersionStaysInfo: a current version is info only.
func TestCVENonVulnerableVersionStaysInfo(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.3.1")
		w.Write([]byte("<html>modern app</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CVE{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 || got[0].Severity != core.SevInfo {
		t.Fatalf("current PHP version should be info-only, got %+v", got)
	}
}

// TestSessionReLogin: when the session expires mid-scan (403 on the first
// protected request), the client re-logins ONCE and retries — the request
// then succeeds. This is the false-negative killer for authenticated scans.
func TestSessionReLogin(t *testing.T) {
	var logins int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			atomic.AddInt32(&logins, 1)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("fresh-%d", logins), Path: "/"})
			fmt.Fprint(w, "<html><body>welcome back</body></html>")
		case r.URL.Path == "/login":
			fmt.Fprint(w, `<form method="post" action="/login"><input name="user"><input type="password" name="pass"></form>`)
		case r.URL.Path == "/protected":
			sid := ""
			for _, c := range r.Cookies() {
				if c.Name == "sid" {
					sid = c.Value
				}
			}
			// no session cookie = expired session: the server refuses
			if sid == "" {
				w.WriteHeader(403)
				fmt.Fprint(w, "<html>forbidden: session expired</html>")
				return
			}
			w.WriteHeader(200)
			fmt.Fprint(w, "<html><body>protected data</body></html>")
		default:
			fmt.Fprint(w, `<html><body>shop</body></html>`)
		}
	}))
	defer ts.Close()

	settings := core.DefaultSettings()
	settings.Target = ts.URL
	settings.AuthEnabled = true
	settings.AuthLoginURL = ts.URL + "/login"
	settings.AuthUsername = "admin"
	settings.AuthPassword = "s3cret"
	settings.Rate = 1000
	mc, rec := vulnHarnessWithSettings(t, &settings)

	// a protected request that 403s on the expired session must trigger
	// the re-login and succeed on the retry
	resp, err := mc.Client.Do(context.Background(), http.MethodGet, ts.URL+"/protected", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200 after re-login, got %d", resp.Status)
	}
	if logins < 1 {
		t.Errorf("expected the re-login to run (logins=%d)", logins)
	}
	if got := rec.all(); len(got) != 0 {
		// the 403 response itself is returned to the caller, not a finding
		t.Logf("note: %d findings (fine)", len(got))
	}
}

// TestUserWordlistPack: wordlists/exposed.txt entries join the probe list.
func TestUserWordlistPack(t *testing.T) {
	// plant the pack in the config dir the loader reads
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Skipf("no config dir: %v", err)
	}
	packDir := filepath.Join(dir, "roastmywebsite", "wordlists")
	if err := os.MkdirAll(packDir, 0o755); err != nil {
		t.Skipf("cannot create wordlist dir: %v", err)
	}
	pack := filepath.Join(packDir, "exposed.txt")
	if err := os.WriteFile(pack, []byte("# comment line\n/my-planted-secret-page\n"), 0o644); err != nil {
		t.Skipf("cannot write pack: %v", err)
	}
	defer os.Remove(pack)

	// the mock serves the planted page with unique content
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/my-planted-secret-page" {
			fmt.Fprint(w, "<html><body>PLANTED-SECRET-PAGE-CONTENT unique data</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>homepage that differs a lot from the secret page</body></html>")
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (ExposedFiles{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if strings.Contains(f.Title, "/my-planted-secret-page") {
			found = true
		}
	}
	if !found {
		t.Fatal("user wordlist path was not probed")
	}
}
