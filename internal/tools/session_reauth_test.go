package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSessionReautherSingleFlightAndCooldown(t *testing.T) {
	var calls int32
	r := NewSessionReauther("sid=old", func(_ context.Context, _ string) (string, error) {
		atomic.AddInt32(&calls, 1)
		return "sid=fresh", nil
	})
	if r.Cookie() != "sid=old" {
		t.Fatalf("initial cookie: %q", r.Cookie())
	}
	c, ok := r.Reauth(context.Background(), "h.example")
	if !ok || c != "sid=fresh" || r.Cookie() != "sid=fresh" {
		t.Fatalf("first reauth: ok=%v c=%q cookie=%q", ok, c, r.Cookie())
	}
	// A second call for the same host inside the cooldown must NOT log in
	// again; it reuses the already-fresh cookie.
	c, ok = r.Reauth(context.Background(), "h.example")
	if !ok || c != "sid=fresh" {
		t.Fatalf("second reauth: ok=%v c=%q", ok, c)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("relogin called %d times, want 1 (cooldown single-flight)", n)
	}
}

func TestSessionReautherDeclineAndNil(t *testing.T) {
	// A relogin that finds no credential returns "" -> not ok, cookie kept.
	r := NewSessionReauther("sid=old", func(_ context.Context, _ string) (string, error) { return "", nil })
	if c, ok := r.Reauth(context.Background(), "h"); ok || c != "" {
		t.Fatalf("decline: ok=%v c=%q", ok, c)
	}
	if r.Cookie() != "sid=old" {
		t.Fatalf("cookie changed on decline: %q", r.Cookie())
	}
	// A nil relogin yields a nil reauther, safe to call.
	var n *SessionReauther = NewSessionReauther("x", nil)
	if n != nil {
		t.Fatalf("nil relogin should give a nil reauther")
	}
	if n.Cookie() != "" {
		t.Fatalf("nil reauther Cookie: %q", n.Cookie())
	}
	if _, ok := n.Reauth(context.Background(), "h"); ok {
		t.Fatalf("nil reauther must not reauth")
	}
}

func TestHTTPToolRelogsInOn401AndRetries(t *testing.T) {
	var reqs int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reqs, 1)
		if r.Header.Get("Cookie") == "sid=fresh" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("sign in"))
	}))
	defer srv.Close()

	reauth := NewSessionReauther("sid=old", func(_ context.Context, _ string) (string, error) { return "sid=fresh", nil })
	env := &Env{Session: &SessionCreds{CookieA: "sid=old"}, Reauth: reauth}
	h := &HTTP{}
	res, err := h.Run(context.Background(), env, json.RawMessage(`{"method":"GET","url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 {
		t.Fatalf("after re-login want 200, got %d", res.Status)
	}
	if n := atomic.LoadInt32(&reqs); n != 2 {
		t.Fatalf("want 2 requests (401 then retry), got %d", n)
	}
	// The reauther now carries the fresh cookie for later requests.
	if reauth.Cookie() != "sid=fresh" {
		t.Fatalf("reauther cookie: %q", reauth.Cookie())
	}
}

func TestHTTPToolDoesNotReloginWithoutSession(t *testing.T) {
	var reqs int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&reqs, 1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	// Reauther wired, but the run has no session: a 403 is the endpoint's, not
	// an expired login, so we must not attempt a re-login.
	reauth := NewSessionReauther("", func(_ context.Context, _ string) (string, error) {
		t.Fatal("relogin must not run without a session")
		return "", nil
	})
	env := &Env{Session: &SessionCreds{}, Reauth: reauth}
	h := &HTTP{}
	res, err := h.Run(context.Background(), env, json.RawMessage(`{"method":"GET","url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 403 {
		t.Fatalf("want 403 unchanged, got %d", res.Status)
	}
	if n := atomic.LoadInt32(&reqs); n != 1 {
		t.Fatalf("want 1 request (no retry), got %d", n)
	}
}
