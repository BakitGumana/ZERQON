package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The run's session headers are bound to the origin of the requested URL: a
// redirect that leaves that origin must not carry Cookie, Bearer or the
// operator's custom auth headers to the new host. Go drops Cookie and
// Authorization cross-domain on its own, but never custom headers and not
// across a port change, which is the leak this guards.
func TestHTTPStripsSessionOnCrossOriginRedirect(t *testing.T) {
	got := make(chan http.Header, 1)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer sink.Close()
	// A different origin from the target: httptest gives each server its own
	// 127.0.0.1:port, so sink's port differs from the target's.
	bouncer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/landing", http.StatusFound)
	}))
	defer bouncer.Close()

	env := &Env{
		// A plain client so the loopback dial is allowed; this test is about
		// the tool's header strip, not the dial guard (covered in httpclient).
		HTTPClient: &http.Client{},
		Session: &SessionCreds{
			CookieA: "sid=secret",
			Bearer:  "tok",
			Headers: map[string]string{"X-Api-Key": "leak-me"},
		},
	}
	raw, _ := json.Marshal(httpArgs{Method: "GET", URL: bouncer.URL + "/start"})
	if _, err := (&HTTP{}).Run(context.Background(), env, raw); err != nil {
		t.Fatalf("http run: %v", err)
	}

	h := <-got
	for _, k := range []string{"Cookie", "Authorization", "X-Api-Key"} {
		if v := h.Get(k); v != "" {
			t.Errorf("session header %q leaked across origin: %q", k, v)
		}
	}
}

// A same-origin redirect (relative path on the same host:port) keeps the
// session - stripping there would break ordinary trailing-slash bounces.
func TestHTTPKeepsSessionOnSameOriginRedirect(t *testing.T) {
	got := make(chan http.Header, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landing", http.StatusFound)
	})
	mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	env := &Env{
		HTTPClient: &http.Client{},
		Session:    &SessionCreds{CookieA: "sid=secret", Headers: map[string]string{"X-Api-Key": "keep-me"}},
	}
	raw, _ := json.Marshal(httpArgs{Method: "GET", URL: srv.URL + "/start"})
	if _, err := (&HTTP{}).Run(context.Background(), env, raw); err != nil {
		t.Fatalf("http run: %v", err)
	}

	h := <-got
	if h.Get("Cookie") == "" || h.Get("X-Api-Key") == "" {
		t.Errorf("same-origin redirect dropped the session: cookie=%q key=%q", h.Get("Cookie"), h.Get("X-Api-Key"))
	}
}
