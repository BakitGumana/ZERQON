package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestRedirectScopeEscapeBlocked pins the audit H-1 fix: a scoped client
// must refuse to follow a redirect that leaves the authorized target.
// The evil host is non-resolvable on purpose: CheckRedirect fires before
// the hop request, so the block must happen before any connection attempt.
func TestRedirectScopeEscapeBlocked(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil-rmw-escape.example/steal", http.StatusFound)
	}))
	defer good.Close()

	st := core.DefaultSettings()
	st.Target = good.URL
	st.Rate = 1000
	st.MaxRedirects = 5
	c, err := New(&st)
	if err != nil {
		t.Fatal(err)
	}
	sc, serr := core.NewScope(good.URL, false)
	if serr != nil {
		t.Fatal(serr)
	}
	c.SetScope(sc)

	_, err = c.Get(context.Background(), good.URL, nil)
	if err == nil {
		t.Fatal("redirect leaving scope must error")
	}
	if !strings.Contains(err.Error(), "scope") {
		t.Errorf("error should mention the scope: %v", err)
	}
}

// TestRedirectWithinScopeAllowed: a redirect that STAYS on the authorized
// target must still be followed (normal app behavior).
func TestRedirectWithinScopeAllowed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		w.Write([]byte("<html><body>home page</body></html>"))
	}))
	defer ts.Close()

	st := core.DefaultSettings()
	st.Target = ts.URL
	st.Rate = 1000
	c, err := New(&st)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := core.NewScope(ts.URL, false)
	c.SetScope(sc)

	resp, err := c.Get(context.Background(), ts.URL+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Body, "home page") {
		t.Errorf("in-scope redirect must be followed, got %.60q", resp.Body)
	}
}
