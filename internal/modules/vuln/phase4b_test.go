package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFFormWithoutToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>
			<form action="/transfer" method="POST"><input name=amount></form>
			<form action="/safe" method="POST"><input name=_csrf value=x><input name=amount></form>
			<form action="/get" method="GET"><input name=q></form>
		</body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CSRF{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 CSRF finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Title, "/transfer") {
		t.Errorf("title=%s", got[0].Title)
	}
}

func TestGraphQLIntrospection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (GraphQL{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 || !strings.Contains(got[0].Title, "introspection") {
		t.Fatalf("expected introspection finding, got %+v", got)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Set-Cookie", "PHPSESSID=abc123; Max-Age=31536000; Path=/")
		w.Body("<html>app</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Session{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 2 {
		t.Fatalf("expected long-lived + missing-flags findings, got %d: %+v", len(got), got)
	}
	seenLong, seenFlags := false, false
	for _, f := range got {
		if strings.Contains(f.Title, "Long-lived") {
			seenLong = true
		}
		if strings.Contains(f.Title, "security flags") {
			seenFlags = true
		}
	}
	if !seenLong || !seenFlags {
		t.Errorf("missing findings: long-lived=%v flags=%v", seenLong, seenFlags)
	}
}

func TestSessionWellConfigured(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Set-Cookie", "PHPSESSID=abc123; Max-Age=1800; Secure; HttpOnly; SameSite=Lax; Path=/")
		w.Body("<html>app</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Session{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("well-configured session must produce no findings, got %+v", got)
	}
}

func TestTakeoverNoFindingsOnLoopback(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Body("<html>ok</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Takeover{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("loopback must produce no takeover findings, got %+v", got)
	}
}
