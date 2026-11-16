package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestPollutionDetected: a server that 500s with a prototype-related error
// on __proto__ merge shapes (control clean) is flagged as suspected.
func TestPollutionDetected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("cfg")
		if strings.Contains(v, "__proto__") || strings.Contains(v, "constructor") {
			w.WriteHeader(500)
			fmt.Fprint(w, `TypeError: Cannot convert undefined or null to object (proto)`)
			return
		}
		w.Write([]byte("<html><body>config ok</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/config", "cfg")
	if err := (Pollution{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 pollution finding, got %d", len(got))
	}
	if got[0].Verdict != core.VerdictSuspected && got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("verdict = %s", got[0].Verdict)
	}
}

// TestPollutionHTMLReflectionSuppressed: a server that merely reflects the
// payload in HTML is NOT prototype pollution — the echo signal requires a
// JSON-structural position.
func TestPollutionHTMLReflectionSuppressed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>config: %s</body></html>", r.URL.Query().Get("cfg"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/config", "cfg")
	if err := (Pollution{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("plain HTML reflection must not be flagged as pollution, got %d", len(got))
	}
}

// TestMassAssignRequiresSession: without a verified session the module
// skips honestly (no findings, no submissions).
func TestMassAssignRequiresSession(t *testing.T) {
	submits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			submits++
		}
		w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddForm(ts.URL+"/profile", "name")
	if err := (MassAssign{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if submits != 0 {
		t.Errorf("no session: module must skip, but %d submits were made", submits)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("no session: expected no findings, got %d", len(got))
	}
}

// TestMassAssignAccepted: with a verified session, an enriched submit the
// server accepts (where the benign one is rejected) is reported.
func TestMassAssignAccepted(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Write([]byte("<html>profile</html>"))
			return
		}
		r.ParseForm()
		if r.FormValue("is_admin") == "true" {
			w.WriteHeader(200)
			fmt.Fprint(w, `<html><body>profile updated: is_admin true, role admin</body></html>`)
			return
		}
		w.WriteHeader(403)
		fmt.Fprint(w, `<html><body>forbidden: insufficient role</body></html>`)
	}))
	defer ts.Close()

	settings := core.DefaultSettings()
	settings.Target = ts.URL
	settings.AuthEnabled = true
	settings.AuthCookie = "sid=x"
	mc, rec := vulnHarnessWithSettings(t, &settings)
	mc.Shared.AddForm(ts.URL+"/profile", "name")
	mc.Shared.SetBrain(&core.TargetModel{
		Target: ts.URL,
		Auth:   core.AuthModel{LoggedIn: true, AuthTested: true},
	})
	if err := (MassAssign{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("accepted enriched submit should be reported")
	}
	if !strings.Contains(got[0].Title, "mass assignment") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestHeaderReflectionFound: a page echoing the Referer/XFF canary is
// reported as a header-reflection surface.
func TestHeaderReflectionFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>last visit from %s (ip %s)</body></html>", r.Header.Get("Referer"), r.Header.Get("X-Forwarded-For"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/")
	if err := (HeaderRefl{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("expected 1 header-reflection finding, got %d", len(got))
	}
}

// TestIPTrustBypass: admin path 403s normally, 200s with a claimed
// localhost X-Forwarded-For — the differential is the finding.
func TestIPTrustBypass(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		xff := r.Header.Get("X-Forwarded-For")
		if r.URL.Path == "/admin" {
			if xff == "127.0.0.1" {
				w.WriteHeader(200)
				fmt.Fprint(w, "<html><body>admin panel</body></html>")
				return
			}
			w.WriteHeader(403)
			fmt.Fprint(w, "<html><body>forbidden</body></html>")
			return
		}
		fmt.Fprintf(w, `<html><body><a href="/admin">admin</a></body></html>`)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/admin")
	if err := (HeaderRefl{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected the IP-trust-bypass finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Title, "IP trust bypass") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestResetPoisonDetected: a reset flow that composes the link from the
// poisoned Host header and reflects it in the response is reported.
func TestResetPoisonDetected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			host = xfh
		}
		if r.Method == http.MethodPost {
			// vulnerable: reset link built from the request-supplied host
			fmt.Fprintf(w, "<html><body>reset link: https://%s/reset?token=abc123</body></html>", host)
			return
		}
		fmt.Fprintf(w, `<html><body><form method="post"><input name="email" type="email"></form></body></html>`)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddPage(ts.URL + "/reset")
	if err := (ResetPoison{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("expected 1 reset-poisoning finding, got %d", len(got))
	}
}

// TestRaceDetected: a server that accepts every identical submit is
// flagged; a locked one (first 200, rest 409) is not.
func TestRaceDetected(t *testing.T) {
	var mu sync.Mutex
	racyCount := 0
	racy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		racyCount++
		n := racyCount
		mu.Unlock()
		w.WriteHeader(200) // accepts everything: no lock
		fmt.Fprintf(w, "order %d placed", n)
	}))
	defer racy.Close()

	lockedCount := 0
	locked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lockedCount++
		n := lockedCount
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(200)
			fmt.Fprint(w, "redeemed once")
			return
		}
		w.WriteHeader(409)
		fmt.Fprint(w, "already redeemed")
	}))
	defer locked.Close()

	// racy target: reported
	mc, rec := vulnHarness(t, racy.URL)
	mc.Shared.AddForm(racy.URL+"/redeem", "code")
	if err := (RaceDetect{Rounds: 4}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("racy action should be flagged, got %d findings", len(got))
	}

	// locked target: silent
	mc2, rec2 := vulnHarness(t, locked.URL)
	mc2.Shared.AddForm(locked.URL+"/redeem", "code")
	if err := (RaceDetect{Rounds: 4}).Run(context.Background(), mc2); err != nil {
		t.Fatal(err)
	}
	if got := rec2.all(); len(got) != 0 {
		t.Fatalf("locked action must not be flagged, got %d findings", len(got))
	}
}
