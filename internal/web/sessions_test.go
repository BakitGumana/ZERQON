package web

// Saved-session endpoints: encrypted at rest, redacted listing, full read
// for handoff, delete, and the browser-capture auto-save.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/auth"
)

func bodyString(t *testing.T, r io.Reader) string {
	t.Helper()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func apiGet(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res, bodyString(t, res.Body)
}

func apiPost(t *testing.T, url, body string) (int, string) {
	t.Helper()
	res, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, bodyString(t, res.Body)
}

func containsStr(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}

func newSessionServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	srv := New(nil, "")
	root := t.TempDir()
	st, err := auth.NewSessionStore(filepath.Join(root, "sessions"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	srv.Sessions = st
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return srv, api
}

func TestSavedSessionEndpoints(t *testing.T) {
	_, api := newSessionServer(t)

	// Save.
	status, body := apiPost(t, api.URL+"/api/sessions",
		`{"host":"App.Example.com","cookie":"sid=s3cr3t; csrf=zz9","bearer":"tok123","headers":{"X-API-Key":"key-1"},"ua":"UA/1"}`)
	if status != http.StatusCreated {
		t.Fatalf("save = %d", status)
	}
	var saved struct {
		ID        string `json:"id"`
		Host      string `json:"host"`
		HasCookie bool   `json:"has_cookie"`
		HasBearer bool   `json:"has_bearer"`
	}
	if err := json.Unmarshal([]byte(body), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ID == "" || saved.Host != "app.example.com" || !saved.HasCookie || !saved.HasBearer {
		t.Fatalf("summary: %+v", saved)
	}
	// The summary response must not echo the secrets back.
	for _, secret := range []string{"s3cr3t", "tok123", "key-1"} {
		if containsStr(body, secret) {
			t.Fatalf("save response leaked %q: %s", secret, body)
		}
	}

	// Listing is redacted.
	res, listBody := apiGet(t, api.URL+"/api/sessions")
	if res.StatusCode != http.StatusOK || !containsStr(listBody, `"has_cookie":true`) {
		t.Fatalf("list = %d %s", res.StatusCode, listBody)
	}
	for _, secret := range []string{"s3cr3t", "tok123"} {
		if containsStr(listBody, secret) {
			t.Fatalf("listing leaked %q", secret)
		}
	}

	// Explicit read returns the full record (the handoff path).
	res, fullBody := apiGet(t, api.URL+"/api/sessions/"+saved.ID)
	if res.StatusCode != http.StatusOK || !containsStr(fullBody, "s3cr3t") {
		t.Fatalf("get = %d %s", res.StatusCode, fullBody)
	}

	// Delete then 404.
	del, err := http.NewRequest(http.MethodDelete, api.URL+"/api/sessions/"+saved.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(del)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	res, _ = apiGet(t, api.URL+"/api/sessions/"+saved.ID)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("get after delete = %d", res.StatusCode)
	}

	// A credential-free record is refused.
	status2, _ := apiPost(t, api.URL+"/api/sessions", `{"host":"x.example.com"}`)
	if status2 != http.StatusBadRequest {
		t.Fatalf("credential-free save = %d, want 400", status2)
	}
}

func TestSavedSessionFromCapture(t *testing.T) {
	srv, api := newSessionServer(t)

	// The browser capture flow saves its finished sessions automatically.
	id, summary := srv.saveCapturedSession("app.example.com", "sid=abc123", "UA/2")
	if id == "" || summary == nil || summary.Source != "browser" || !summary.HasCookie {
		t.Fatalf("capture save: %q %+v", id, summary)
	}
	res, body := apiGet(t, api.URL+"/api/sessions")
	if res.StatusCode != http.StatusOK || !containsStr(body, `"source":"browser"`) {
		t.Fatalf("list after capture = %d %s", res.StatusCode, body)
	}
	if containsStr(body, "abc123") {
		t.Fatal("listing leaked the captured cookie")
	}
	// An empty capture saves nothing.
	if id2, _ := srv.saveCapturedSession("app.example.com", "  ", ""); id2 != "" {
		t.Fatal("an empty capture must not create a session")
	}
}
