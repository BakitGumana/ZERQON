package vuln

// Multi-role A/B tests (Session 5): the auth_matrix module diffs access
// across role A (configured session), optional role B and anonymous.
// The mock server answers per-cookie so all three verdicts are pinned.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// roleServer: /admin answers differently per identity.
//   - cookieA session        → 200 admin panel
//   - cookieB (roleServer.b) → 200 same admin panel OR 403 (configurable)
//   - anonymous              → 200 identical admin (anonOpen) OR 200 login page
type roleServer struct {
	*httptest.Server
	b        string // role B cookie value
	anonOpen bool   // anonymous sees the admin panel too
	bDenied  bool   // role B is refused (separation works)
}

func newRoleServer(b string, anonOpen, bDenied bool) *roleServer {
	rs := &roleServer{b: b, anonOpen: anonOpen, bDenied: bDenied}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		switch {
		case strings.Contains(cookie, "sessionA"):
			w.Write([]byte("<html><body>ADMIN PANEL — users, settings, logs</body></html>"))
		case strings.Contains(cookie, "sessionB"):
			if rs.bDenied {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte("forbidden"))
				return
			}
			w.Write([]byte("<html><body>ADMIN PANEL — users, settings, logs</body></html>"))
		default:
			if rs.anonOpen {
				w.Write([]byte("<html><body>ADMIN PANEL — users, settings, logs</body></html>"))
				return
			}
			w.Write([]byte("<html><body>Please log in</body></html>"))
		}
	}))
	return rs
}

func seedAdminPage(mc *core.ModuleContext, url string) {
	mc.Shared.AddPage(url)
	mc.Shared.AddParams(url, "q")
}

func TestAuthMatrixAnonymousAccess(t *testing.T) {
	rs := newRoleServer("", true, false)
	defer rs.Close()

	settings := core.DefaultSettings()
	settings.Target = rs.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sessionA=1"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	seedAdminPage(mc, rs.URL+"/admin")

	if err := (AuthMatrix{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("anonymous access to the admin panel must produce a finding")
	}
	if !strings.Contains(got[0].Title, "Anonymous access") {
		t.Errorf("wrong finding: %s", got[0].Title)
	}
	if got[0].Severity != core.SevHigh {
		t.Errorf("anonymous access must be high, got %s", got[0].Severity)
	}
}

func TestAuthMatrixNoRoleSeparation(t *testing.T) {
	rs := newRoleServer("sessionB=2", false, false)
	defer rs.Close()

	settings := core.DefaultSettings()
	settings.Target = rs.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sessionA=1"
	settings.AuthCookieB = "sessionB=2"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	seedAdminPage(mc, rs.URL+"/admin")

	if err := (AuthMatrix{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("identical admin content for both roles must produce a finding")
	}
	if !strings.Contains(got[0].Title, "No role separation") {
		t.Errorf("wrong finding: %s", got[0].Title)
	}
}

func TestAuthMatrixSeparationWorking(t *testing.T) {
	rs := newRoleServer("sessionB=2", false, true) // role B gets 403
	defer rs.Close()

	settings := core.DefaultSettings()
	settings.Target = rs.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sessionA=1"
	settings.AuthCookieB = "sessionB=2"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	seedAdminPage(mc, rs.URL+"/admin")

	if err := (AuthMatrix{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("working role separation must NOT produce findings, got %d", len(got))
	}
}

func TestAuthMatrixLoginWallSuppressed(t *testing.T) {
	// anonymous gets a LOGIN PAGE with 200 (the classic FP shape):
	// body similarity is low → no finding
	rs := newRoleServer("", false, false)
	defer rs.Close()

	settings := core.DefaultSettings()
	settings.Target = rs.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sessionA=1"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	seedAdminPage(mc, rs.URL+"/admin")

	if err := (AuthMatrix{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("200-with-login-page must be suppressed, got %d finding(s)", len(got))
	}
}

func TestAuthMatrixNeedsSession(t *testing.T) {
	rs := newRoleServer("", false, false)
	defer rs.Close()

	settings := core.DefaultSettings()
	settings.Target = rs.URL // no cookies configured
	mc, rec := vulnHarnessWithSettings(t, &settings)
	seedAdminPage(mc, rs.URL+"/admin")

	if err := (AuthMatrix{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("no session configured: module must stay passive, got %d finding(s)", len(got))
	}
}

func TestMatrixTargetsRanksPrivileged(t *testing.T) {
	rs := newRoleServer("", false, false)
	defer rs.Close()
	settings := core.DefaultSettings()
	settings.Target = rs.URL
	mc, _ := vulnHarnessWithSettings(t, &settings)
	mc.Shared.AddPage(rs.URL + "/blog/post-1")
	mc.Shared.AddPage(rs.URL + "/admin/panel")
	mc.Shared.AddPage(rs.URL + "/user/profile")
	mc.Shared.AddPage(rs.URL + "/about")

	got := matrixTargets(mc, 12)
	if len(got) == 0 {
		t.Fatal("expected privileged targets")
	}
	// /admin/panel (2 keyword hits) must rank before /user/profile (1)
	admin := -1
	user := -1
	for i, u := range got {
		if strings.HasSuffix(u, "/admin/panel") {
			admin = i
		}
		if strings.HasSuffix(u, "/user/profile") {
			user = i
		}
	}
	if admin == -1 || user == -1 {
		t.Fatalf("privileged pages missing from targets: %v", got)
	}
	if admin > user {
		t.Errorf("/admin/panel must rank before /user/profile: %v", got)
	}
	for _, u := range got {
		if strings.HasSuffix(u, "/about") || strings.HasSuffix(u, "/blog/post-1") {
			t.Errorf("non-privileged page selected: %s", u)
		}
	}
}
