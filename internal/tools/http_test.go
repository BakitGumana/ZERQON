package tools

// Regression for the request-dump-after-body-consumed bug: the http tool
// dumped the request into the traffic store AFTER client.Do had consumed and
// closed req.Body. DumpRequestOut then serialised an empty body against the
// still-nonzero Content-Length and returned
// "http: ContentLength=N with Body length 0" - so every request that carried
// a body failed at capture time even though it had already reached the target
// and its response had been read. These tests guard both halves: the server
// still receives the body, and the captured wire bytes contain it.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

func TestHTTPPostBodyReachesServerAndIsCaptured(t *testing.T) {
	const body = `{"username":"admin","payload":"' OR 1=1--"}`

	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	st := traffic.NewMemoryStore()
	env := &Env{TaskID: "task-1", Traffic: st}
	tool := NewHTTP()

	args, _ := json.Marshal(httpArgs{Method: "POST", URL: srv.URL, Body: body})
	res, err := tool.Run(context.Background(), env, json.RawMessage(args))
	if err != nil {
		// The pre-fix failure mode surfaced exactly here.
		t.Fatalf("POST with a body returned an error: %v", err)
	}

	// 1. The target actually received the body (the request really went out).
	if gotBody != body {
		t.Fatalf("server received body %q, want %q", gotBody, body)
	}

	// 2. The captured request wire bytes contain the body, so a finding that
	//    binds this exchange as proof shows what was sent.
	if res.TrafficID == "" {
		t.Fatal("no traffic id returned")
	}
	blob, err := TrafficBlob{}.Run(context.Background(), env,
		json.RawMessage(fmt.Sprintf(`{"id":%q,"which":"request"}`, res.TrafficID)))
	if err != nil {
		t.Fatalf("traffic blob: %v", err)
	}
	if !strings.Contains(string(blob.Output), body) {
		t.Fatalf("captured request is missing the body; got:\n%s", blob.Output)
	}
	// And it must be a POST, not a degenerate empty-body dump.
	if !strings.Contains(string(blob.Output), "POST ") {
		t.Fatalf("captured request is not a POST; got:\n%s", blob.Output)
	}
}

// The autonomous screen's "Session cookie" holder rides a run as
// Env.Session (CookieA/Bearer/Headers). This pins the mechanism that makes
// that cookie reach the wire: the http tool every worker uses must stamp the
// session onto an outgoing request that did not set its own, so an
// authenticated campaign is actually authenticated.
func TestHTTPSessionCredsRideTheRequest(t *testing.T) {
	var gotCookie, gotAuth, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Role")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	env := &Env{
		TaskID:  "task-1",
		Traffic: traffic.NewMemoryStore(),
		Session: &SessionCreds{
			CookieA: "sid=abc123",
			Bearer:  "tok-xyz",
			Headers: map[string]string{"X-Role": "admin"},
		},
	}
	args, _ := json.Marshal(httpArgs{Method: "GET", URL: srv.URL})
	if _, err := NewHTTP().Run(context.Background(), env, json.RawMessage(args)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if gotCookie != "sid=abc123" {
		t.Fatalf("Cookie = %q, want the session cookie sid=abc123", gotCookie)
	}
	if gotAuth != "Bearer tok-xyz" {
		t.Fatalf("Authorization = %q, want Bearer tok-xyz", gotAuth)
	}
	if gotCustom != "admin" {
		t.Fatalf("X-Role = %q, want the session header admin", gotCustom)
	}
}

// An empty holder must not stamp anything - an unauthenticated run stays
// unauthenticated, no phantom Cookie header.
func TestHTTPNoSessionSendsNoCookie(t *testing.T) {
	var hadCookie bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hadCookie = r.Header["Cookie"]
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	env := &Env{TaskID: "task-1", Traffic: traffic.NewMemoryStore()}
	args, _ := json.Marshal(httpArgs{Method: "GET", URL: srv.URL})
	if _, err := NewHTTP().Run(context.Background(), env, json.RawMessage(args)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if hadCookie {
		t.Fatal("a run with no session must not send a Cookie header")
	}
}

// An explicit per-request Cookie wins over the session holder (the model is
// deliberately probing with its own credential).
func TestHTTPExplicitCookieBeatsSession(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	env := &Env{TaskID: "task-1", Traffic: traffic.NewMemoryStore(), Session: &SessionCreds{CookieA: "sid=session"}}
	args, _ := json.Marshal(httpArgs{Method: "GET", URL: srv.URL, Headers: map[string]string{"Cookie": "sid=explicit"}})
	if _, err := NewHTTP().Run(context.Background(), env, json.RawMessage(args)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if gotCookie != "sid=explicit" {
		t.Fatalf("Cookie = %q, want the explicit sid=explicit to win", gotCookie)
	}
}

// A GET (empty body) must keep working unchanged - the fix must not regress
// the common no-body path.
func TestHTTPGetStillCaptured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()

	st := traffic.NewMemoryStore()
	env := &Env{TaskID: "task-1", Traffic: st}

	args, _ := json.Marshal(httpArgs{Method: "GET", URL: srv.URL})
	res, err := NewHTTP().Run(context.Background(), env, json.RawMessage(args))
	if err != nil {
		t.Fatalf("GET returned an error: %v", err)
	}
	if res.TrafficID == "" {
		t.Fatal("no traffic id returned for GET")
	}
}
