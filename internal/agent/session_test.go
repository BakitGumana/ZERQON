package agent

// C8 session tests: the operator's credentials ride every probe (memory
// only), a dying session is caught by the canary (and re-authenticated
// when credentials exist), role diffs raise authz findings, and — the
// tripwire — the cookie value appears NOWHERE in the transcript, the
// events, or the store.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

const testSecret = "TOPSECRETCOOKIEVALUE"

func TestSessionRidesEveryProbeAndNeverLeaks(t *testing.T) {
	var gotCookie int32
	var sawSecret int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), testSecret) {
			atomic.AddInt32(&gotCookie, 1)
		}
		if strings.Contains(r.URL.RawQuery, testSecret) {
			atomic.AddInt32(&sawSecret, 1)
		}
		_, _ = w.Write([]byte("<html>page</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/a","why":"one"}`,
			`{"url":"` + target.URL + `/b","why":"two"}`,
		},
		summary: `{"summary":"done"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	var events []AgentEvent
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 4,
		Session: &SessionCredentials{CookieA: "session=" + testSecret},
		Emitter: func(ev AgentEvent) { events = append(events, ev) },
	})
	if err != nil {
		t.Fatal(err)
	}
	// canary (root) + 2 probes all ride the session
	if atomic.LoadInt32(&gotCookie) < 3 {
		t.Fatalf("session cookie rode %d requests, want >= 3 (canary + 2 probes)", gotCookie)
	}
	if atomic.LoadInt32(&sawSecret) != 0 {
		t.Fatal("the cookie value leaked into a request URL")
	}
	if sawSecret != 0 {
		t.Fatal("the cookie value leaked into a request URL")
	}
	// THE tripwire: the cookie value appears nowhere in the store or events
	for _, ev := range events {
		if strings.Contains(ev.Text, testSecret) || strings.Contains(ev.URL, testSecret) {
			t.Fatalf("cookie leaked into an event: %+v", ev)
		}
	}
	log, _ := st.ListAgentLog(scanID, 0)
	for _, r := range log {
		if strings.Contains(r.Snippet, testSecret) || strings.Contains(r.Why, testSecret) ||
			strings.Contains(r.URL, testSecret) || strings.Contains(r.Error, testSecret) {
			t.Fatalf("cookie leaked into the transcript: %+v", r)
		}
	}
	meta, _ := st.GetScan(scanID)
	_ = meta
	_ = res
}

func TestSessionCanaryReAuthenticates(t *testing.T) {
	// deterministic: the root 401s the STALE cookie and 200s the REISSUED
	// one; /login reissues. Canary step 1 → 401 → form login → recovered.
	var logins int32
	var protectedReissued int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			atomic.AddInt32(&logins, 1)
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "REISSUED"})
			_, _ = w.Write([]byte("welcome"))
		case "/protected":
			if strings.Contains(r.Header.Get("Cookie"), "REISSUED") {
				atomic.AddInt32(&protectedReissued, 1)
				_, _ = w.Write([]byte("protected page"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("401 — stale"))
		default:
			if strings.Contains(r.Header.Get("Cookie"), "REISSUED") {
				_, _ = w.Write([]byte("root ok"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("401 — stale root"))
		}
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/protected","why":"first look"}`},
		summary: `{"summary":"recovered"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	var recovered bool
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 4,
		Session: &SessionCredentials{
			CookieA:  "session=" + testSecret,
			LoginURL: target.URL + "/login",
			Username: "op",
			Password: "pw",
		},
		Emitter: func(ev AgentEvent) {
			if ev.Kind == EventCanary && strings.Contains(ev.Text, "re-authenticated") {
				recovered = true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !recovered {
		t.Fatal("the canary must report the re-authentication")
	}
	if atomic.LoadInt32(&logins) != 1 {
		t.Errorf("login performed %d times, want 1", logins)
	}
	if atomic.LoadInt32(&protectedReissued) < 1 {
		t.Errorf("the reissued cookie must ride the probes")
	}
	if res.Steps != 1 {
		t.Errorf("probe step: %+v", res)
	}
}

func TestSessionLostContinuesUnauthenticated(t *testing.T) {
	// the target 401s everything with the stale cookie: canary step 1
	// detects the loss, no credentials → loud unauthenticated continuation
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("401 — stale session"))
			return
		}
		_, _ = w.Write([]byte("anonymous view"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/a","why":"probe"}`},
		summary: `{"summary":"anon"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	var lost bool
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 3,
		Session: &SessionCredentials{CookieA: "session=" + testSecret},
		Emitter: func(ev AgentEvent) {
			if ev.Kind == EventCanary && strings.Contains(ev.Text, "continuing unauthenticated") {
				lost = true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !lost {
		t.Fatal("the lost session must be reported loudly")
	}
	if res.Steps != 1 {
		t.Fatalf("the run must continue unauthenticated: %+v", res)
	}
}

func TestRoleDiffFindsAuthzGap(t *testing.T) {
	// role a (admin cookie) sees the record; role b (user cookie) gets a
	// 403 — wait, a diff the OTHER way is the interesting one: b sees
	// DATA it should not. Here: a → 200 "admin data", b → 200 "user data",
	// different lengths → material diff → authz finding.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.Header.Get("Cookie"), "admin=1"):
			_, _ = w.Write([]byte(fmt.Sprintf(`{"role":"admin","secret":"%s"}`, strings.Repeat("x", 80))))
		case strings.Contains(r.Header.Get("Cookie"), "user=1"):
			_, _ = w.Write([]byte(`{"role":"user","secret":""}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("401"))
		}
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/api/record/1","why":"read the record"}`},
		summary: `{"summary":"diffed"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	// the crawl discovered /api/record/1 before the model proposed it (in
	// production the model only knows paths from the case file) - seed the
	// grounding surface WITHOUT queueing (the model still proposes it)
	fr := NewFrontier(2, 8)
	fr.SeedKnown(target.URL + "/api/record/1")
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 3, Frontier: fr,
		Session: &SessionCredentials{CookieA: "admin=1", CookieB: "user=1"},
		Roles:   []string{RoleA, RoleB},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, _ := st.ListFindings(scanID)
	var diff *core.Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "role-diff") {
			diff = &findings[i].Finding
		}
	}
	if diff == nil {
		t.Fatalf("role diff must raise an authz finding: %d findings", len(findings))
	}
	if diff.Confidence < 0.59 || diff.Verdict != core.VerdictSuspected {
		t.Errorf("role-diff finding grade wrong: %+v", diff)
	}
	if res.Steps != 1 {
		t.Errorf("role variants never count as steps: %+v", res)
	}
}

func TestSessionNotPersisted(t *testing.T) {
	// memory-only: the store holds no trace of the credentials
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)
	fm := &fakeModel{model: "m", probes: []string{`{"url":"` + target.URL + `/a","why":"p"}`}, summary: `{"summary":"s"}`}
	a, _ := New(st, fm, llm.DefaultConfig(), target.URL)
	if _, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 2,
		Session: &SessionCredentials{CookieA: "session=" + testSecret, Bearer: "BEARERTOKEN"},
	}); err != nil {
		t.Fatal(err)
	}
	log, _ := st.ListAgentLog(scanID, 0)
	for _, r := range log {
		if strings.Contains(r.Snippet+ r.Why + r.URL + r.Error, testSecret) || strings.Contains(r.Snippet+r.Why+r.URL, "BEARERTOKEN") {
			t.Fatalf("credential persisted: %+v", r)
		}
	}
}
