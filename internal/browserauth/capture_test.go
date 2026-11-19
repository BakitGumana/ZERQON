package browserauth

// Session capture tests (Session 8b): the pure cookie logic — scoping to
// the target (never carrying the IdP's own cookies), header building, and
// the manager's no-active-capture behavior. The full browser flow needs a
// real Chrome window; the endpoints are thin over this logic.

import (
	"strings"
	"testing"

	"github.com/chromedp/cdproto/network"
)

func cookie(name, domain string) *network.Cookie {
	return &network.Cookie{Name: name, Value: "v-" + name, Domain: domain}
}

func TestFilterCookiesScopesToTarget(t *testing.T) {
	all := []*network.Cookie{
		cookie("app_session", "app.example.com"),
		cookie("site_wide", ".example.com"),
		cookie("parent", "example.com"),
		cookie("sub_other", "other.example.com"),
		cookie("google_state", "accounts.google.com"),
		cookie("gsession", ".google.com"),
		cookie("cloudflare_cf", ".cloudflareinsights.com"),
	}
	got := FilterCookies(all, "app.example.com")
	names := map[string]bool{}
	for _, c := range got {
		names[c.Name] = true
	}
	for _, want := range []string{"app_session", "site_wide", "parent"} {
		if !names[want] {
			t.Errorf("expected cookie %q for the target, missing", want)
		}
	}
	for _, banned := range []string{"sub_other", "google_state", "gsession", "cloudflare_cf"} {
		if names[banned] {
			t.Errorf("cookie %q must NOT be carried: scans never send identity-provider or sibling-domain state", banned)
		}
	}
}

func TestHeaderOf(t *testing.T) {
	h := headerOf([]*network.Cookie{cookie("a", "x.com"), cookie("b", "x.com")})
	if h != "a=v-a; b=v-b" {
		t.Errorf("header %q, want %q", h, "a=v-a; b=v-b")
	}
	if headerOf(nil) != "" {
		t.Error("no cookies should yield an empty header")
	}
}

func TestManagerNoActiveCapture(t *testing.T) {
	m := NewManager()
	if st := m.Status(); st.Status != "none" {
		t.Errorf("fresh manager status %q, want none", st.Status)
	}
	if _, _, err := m.Finish(); err == nil {
		t.Error("finish with no capture should error")
	}
	m.Abort() // must be a no-op, not a panic
	if st := m.Status(); st.Status != "none" {
		t.Errorf("abort-with-none status %q, want none", st.Status)
	}
}

func TestStartRequiresBrowserAndTarget(t *testing.T) {
	m := NewManager()
	if _, err := m.Start("", ""); err == nil {
		t.Error("empty target accepted")
	}
	// a real Start would open a browser window — the headed flow is
	// verified manually; the unit surface is the guards above.
	_ = strings.TrimSpace
}
