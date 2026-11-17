package brain

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/httpclient"
)

func TestClassifyParamRoles(t *testing.T) {
	cases := []struct {
		name, in, sample string
		want             core.ParamRole
	}{
		{"categoryid", "query", "3", core.RoleObjectID}, // real-world LMS param
		{"id", "query", "42", core.RoleObjectID},
		{"user_id", "query", "8", core.RoleObjectID},
		{"record", "query", "9917", core.RoleObjectID},
		{"invoice_no", "query", "5001", core.RoleObjectID},
		{"token", "query", "aabbccddeeff00112233", core.RoleToken},
		{"sort", "query", "title", core.RoleSort},
		{"orderby", "query", "date", core.RoleSort},
		{"redirect_uri", "query", "https://x/y", core.RoleRedirect},
		{"next", "query", "/dashboard", core.RoleRedirect},
		{"file", "query", "report.pdf", core.RoleFile},
		{"email", "form", "a@b.com", core.RoleEmail},
		{"q", "query", "lms", core.RoleSearch},
		{"page", "query", "2", core.RolePaging},
		{"lang", "query", "en", core.RoleLanguage},
		{"mystery", "query", "8f3ac1d2e98b45c7a1d0e6f2b3c4d5e6", core.RoleObjectID}, // uuid-shaped value
		{"notes", "query", "hello world", core.RoleFreeText},
	}
	for _, c := range cases {
		p := ClassifyParam("https://x/path", c.name, c.in, c.sample)
		if p.Role != c.want {
			t.Errorf("%s (sample %q): got role %s, want %s (why: %s)", c.name, c.sample, p.Role, c.want, p.Why)
		}
		if p.Why == "" || p.Prior <= 0 {
			t.Errorf("%s: classification must carry a reason and a positive prior", c.name)
		}
	}
}

func TestIDishCoversCommonIDNames(t *testing.T) {
	// names a naive ^(id|user_id)$ regex misses but humans recognize
	for _, n := range []string{"categoryid", "courseid", "orderid", "docid", "invoiceno", "ref"} {
		if !idish(n) {
			t.Errorf("idish(%q) = false, want true", n)
		}
	}
	for _, n := range []string{"valid", "paid", "search", "page"} {
		if idish(n) {
			t.Errorf("idish(%q) = true, want false", n)
		}
	}
}

func TestDynamicTokensFindsNonces(t *testing.T) {
	page := func(nonce, ts string) string {
		return fmt.Sprintf(`<html><head><meta charset="utf-8"></head><body data-nonce="%s"><p>Moodle LMS dashboard</p><span class="time">%s</span><script src="/lib/static.js"></script></body></html>`, nonce, ts)
	}
	toks := dynamicTokens(page("a1b2c3d4e5f6g7h8", "1760000000"), page("z9y8x7w6v5u4t3s2", "1760000900"))
	joined := strings.Join(toks, ",")
	if !strings.Contains(joined, "a1b2c3d4e5f6g7h8") && !strings.Contains(joined, "z9y8x7w6v5u4t3s2") {
		t.Fatalf("dynamic tokens should contain the changed nonce, got %v", toks)
	}
	if strings.Contains(joined, "Moodle") || strings.Contains(joined, "lib") {
		t.Fatalf("static content must not appear as dynamic: %v", toks)
	}
}

// TestProfileEndToEnd runs the full profiler against a noisy local target:
// the page contains a per-request nonce (body variance + dynamic tokens),
// 404s on unknown paths (soft-404), and sets a session cookie.
func TestProfileEndToEnd(t *testing.T) {
	var nonce int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "rmw-probe-nonexistent") {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "abc123", Path: "/"})
		fmt.Fprintf(w, `<html><body><h1>School LMS</h1><p>token-%d</p></body></html>`, atomic.AddInt64(&nonce, 1))
	}))
	defer ts.Close()

	st := core.DefaultSettings()
	st.Target = ts.URL
	st.Rate = 1000
	st.Jitter = 0
	client, err := httpclient.New(&st)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := core.NewScope(ts.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	shared := core.NewScanShared()
	shared.AddTech("nginx")
	bus := &core.EventBus{}
	mc := core.NewModuleContext("brain", &st, scope, bus, shared, client, nil, nil)

	// subscribe BEFORE profiling: the bus drops events with no subscriber,
	// and everything the brain publishes is published synchronously
	var reasoningEvents int64
	sub := bus.Subscribe(64)
	done := make(chan struct{})
	go func() {
		for ev := range sub {
			if ev.Kind == core.EventReasoning {
				atomic.AddInt64(&reasoningEvents, 1)
				select {
				case <-done:
				default:
					close(done)
				}
			}
		}
	}()

	model := Profiler{}.Profile(context.Background(), mc, core.AuthModel{AuthTested: true, LoggedIn: false, Notes: "none"})
	if model == nil {
		t.Fatal("no model returned")
	}
	if model.Noise.Samples < 4 {
		t.Errorf("expected >=4 samples, got %d", model.Noise.Samples)
	}
	if model.Noise.BodyVariance <= 0 {
		t.Errorf("page changes per request (token-%d), body variance should be > 0", nonce)
	}
	if len(model.Noise.DynamicTokens) == 0 {
		t.Error("expected the per-request token to be flagged as dynamic")
	}
	if model.Noise.Soft404Status != 404 {
		t.Errorf("soft-404 status = %d, want 404", model.Noise.Soft404Status)
	}
	if model.Noise.Soft404Sim >= 0.95 {
		t.Errorf("soft-404 body should differ from the real page (sim %.2f)", model.Noise.Soft404Sim)
	}
	if !model.Auth.HasCookie("PHPSESSID") {
		t.Errorf("PHPSESSID not recorded, cookies: %v", model.Auth.CookieNames)
	}
	foundNginx := false
	for _, tech := range model.Tech {
		if tech.Name == "nginx" {
			foundNginx = true
		}
	}
	if !foundNginx {
		t.Error("tech carried over from Shared missing")
	}

	// profile reasoning steps reached the bus
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no reasoning events published")
	}
	if atomic.LoadInt64(&reasoningEvents) == 0 {
		t.Error("expected reasoning events on the bus")
	}
}

func TestSetParamKeepsStrongest(t *testing.T) {
	m := &core.TargetModel{Target: "x"}
	m.SetParam(core.ParamSem{URL: "u", Name: "id", In: "query", Role: core.RoleNumeric, Prior: 0.4})
	m.SetParam(core.ParamSem{URL: "u", Name: "id", In: "query", Role: core.RoleObjectID, Prior: 0.75})
	if got := m.RoleFor("u", "id"); got != core.RoleObjectID {
		t.Fatalf("RoleFor = %s, want object-id (stronger classification should win)", got)
	}
}
