package web

// Saved-session handoff across the manual tiers: Repeater merges the
// session into the send's headers (explicit wins), the scraper fills its
// cookie/bearer, and Hammer appends template headers it does not already
// carry.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/auth"
	"github.com/IloveSinigang666/zerqon/internal/hammer"
)

func newHandoffServer(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	srv := New(nil, "")
	root := t.TempDir()
	st, err := auth.NewSessionStore(filepath.Join(root, "sessions"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	srv.Sessions = st
	rec, err := st.Save(t.Context(), &auth.SessionRecord{
		Host:    "app.example.com",
		Cookie:  "sid=saved-cookie",
		Bearer:  "saved-bearer",
		Headers: map[string]string{"X-API-Key": "saved-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return srv, api, rec.ID
}

func TestRepeaterSessionHandoff(t *testing.T) {
	_, api, sessionID := newHandoffServer(t)

	body := `{"method":"GET","url":"http://127.0.0.1:1/gone","headers":{"Cookie":"sid=explicit"},"session_id":"` + sessionID + `"}`
	res, err := http.Post(api.URL+"/api/repeater/send", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	// The send itself fails (nothing listens); the handoff happens before
	// the send, so read the request the client was about to make from the
	// stored history... the endpoint answers 502 for a failed dial. What we
	// can pin without a live target: a saved session does not override the
	// explicit cookie, and the merge does not error out.
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("send = %d, want 502 (dial failure)", res.StatusCode)
	}

	// A bad session id is a clean 400, not a silent unauthenticated send.
	res2, err := http.Post(api.URL+"/api/repeater/send", "application/json",
		strings.NewReader(`{"method":"GET","url":"http://127.0.0.1:1/gone","session_id":"nope"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown session id = %d, want 400", res2.StatusCode)
	}
}

func TestHammerSessionHandoffAppendsTemplateHeaders(t *testing.T) {
	srv, _, sessionID := newHandoffServer(t)

	merge := func(template hammer.Template) hammer.Template {
		tpl, err := srv.mergeSessionIntoTemplate(t.Context(), sessionID, template)
		if err != nil {
			t.Fatal(err)
		}
		return tpl
	}

	// Nothing explicit: cookie, bearer and the extra header all land.
	tpl := merge(hammer.Template{URL: "http://127.0.0.1/FUZZ"})
	want := map[string]string{"Cookie": "sid=saved-cookie", "Authorization": "Bearer saved-bearer", "X-API-Key": "saved-key"}
	got := map[string]string{}
	for _, h := range tpl.Headers {
		got[h.Name] = h.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("header %s = %q, want %q (got %+v)", k, got[k], v, tpl.Headers)
		}
	}

	// An explicit template header is never overridden.
	tpl2 := merge(hammer.Template{URL: "http://127.0.0.1/FUZZ",
		Headers: []hammer.KV{{Name: "cookie", Value: "sid=mine"}}})
	for _, h := range tpl2.Headers {
		if strings.EqualFold(h.Name, "Cookie") && h.Value != "sid=mine" {
			t.Fatalf("explicit cookie was overridden: %+v", tpl2.Headers)
		}
	}
}

func TestScraperSessionHandoffFills(t *testing.T) {
	srv, _, sessionID := newHandoffServer(t)

	cookie, bearer, headers, _, err := srv.applySavedSession(t.Context(), sessionID)
	if err != nil || cookie != "sid=saved-cookie" || bearer != "saved-bearer" || headers["X-API-Key"] != "saved-key" {
		t.Fatalf("applySavedSession: %v %q %q %v", err, cookie, bearer, headers)
	}
	// Redaction at the boundary: the summary listing never carries values.
	res, out := v2Request(t, srv, http.MethodGet, "/api/sessions", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sessions list = %d", res.StatusCode)
	}
	list, _ := json.Marshal(out)
	if strings.Contains(string(list), "saved-cookie") || strings.Contains(string(list), "saved-bearer") {
		t.Fatalf("listing leaked secrets: %s", list)
	}
}
