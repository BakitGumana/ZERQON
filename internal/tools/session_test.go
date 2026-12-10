package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// trafficStoreForTest seeds one captured GET exchange against the target.
func trafficStoreForTest(target string) *traffic.MemoryStore {
	ts := traffic.NewMemoryStore()
	rec := &traffic.Record{ID: "t-1", TaskID: "task-1", Method: "GET", URL: target + "/"}
	req := "GET / HTTP/1.1\r\nHost: " + strings.TrimPrefix(target, "http://") + "\r\n\r\n"
	_ = ts.Put(context.Background(), rec, []byte(req), []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	return ts
}

func TestSessionInjectsIntoHTTP(t *testing.T) {
	var gotCookie, gotAuth, gotAPIKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("X-API-Key")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	env := &Env{Session: &SessionCreds{
		CookieA: "sid=abc123",
		Bearer:  "tok456",
		Headers: map[string]string{"X-API-Key": "key789"},
	}}
	h := &HTTP{}
	res, err := h.Run(context.Background(), env, json.RawMessage(
		`{"method":"GET","url":"` + srv.URL + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 {
		t.Fatalf("status: %d", res.Status)
	}
	if gotCookie != "sid=abc123" || gotAuth != "Bearer tok456" || gotAPIKey != "key789" {
		t.Fatalf("session not injected: cookie=%q auth=%q key=%q", gotCookie, gotAuth, gotAPIKey)
	}
}

func TestSessionNeverOverridesExplicitHeaders(t *testing.T) {
	// A/B role diffing works because the model's explicit Cookie wins.
	var gotCookie, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	env := &Env{Session: &SessionCreds{CookieA: "sid=primary", Bearer: "primary-tok"}}
	h := &HTTP{}
	_, err := h.Run(context.Background(), env, json.RawMessage(
		`{"method":"GET","url":"` + srv.URL + `","headers":{"Cookie":"sid=role-b"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if gotCookie != "sid=role-b" {
		t.Fatalf("explicit cookie overridden: %q", gotCookie)
	}
	// Bearer still fills in (the model set no Authorization).
	if gotAuth != "Bearer primary-tok" {
		t.Fatalf("bearer fill-in broken: %q", gotAuth)
	}
}

func TestSessionInjectsIntoProxyReplay(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ts := trafficStoreForTest(srv.URL)
	env := &Env{TaskID: "task-1", Traffic: ts,
		Session: &SessionCreds{CookieA: "sid=replayed"}}
	p := &Proxy{}
	if _, err := p.Run(context.Background(), env, json.RawMessage(
		`{"traffic_id":"t-1"}`)); err != nil {
		t.Fatal(err)
	}
	if gotCookie != "sid=replayed" {
		t.Fatalf("session not injected into replay: %q", gotCookie)
	}
}

func TestSessionNoOverrideInProxy(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ts := trafficStoreForTest(srv.URL)
	env := &Env{TaskID: "task-1", Traffic: ts,
		Session: &SessionCreds{CookieA: "sid=primary"}}
	p := &Proxy{}
	if _, err := p.Run(context.Background(), env, json.RawMessage(
		`{"traffic_id":"t-1","headers":{"Cookie":"sid=role-b"}}`)); err != nil {
		t.Fatal(err)
	}
	if gotCookie != "sid=role-b" {
		t.Fatalf("explicit cookie overridden in replay: %q", gotCookie)
	}
}

func TestParseCookieHeader(t *testing.T) {
	pairs := ParseCookieHeader("sid=abc; theme=dark; broken; =empty; k=v; w=x")
	want := [][2]string{{"sid", "abc"}, {"theme", "dark"}, {"k", "v"}, {"w", "x"}}
	if len(pairs) != len(want) {
		t.Fatalf("pairs: %v", pairs)
	}
	for i, p := range want {
		if pairs[i] != p {
			t.Fatalf("pair %d: %v want %v", i, pairs[i], p)
		}
	}
	if pairs := ParseCookieHeader(""); pairs != nil {
		t.Fatal("empty header must yield no pairs")
	}
}

func TestApplyNilSafe(t *testing.T) {
	var s *SessionCreds
	h := map[string]string{"A": "b"}
	s.Apply(h) // must not panic
	if h["A"] != "b" {
		t.Fatal("existing header changed")
	}
	if !s.Empty() {
		t.Fatal("nil session is empty")
	}
}
