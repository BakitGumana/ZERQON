package web

// Login-agent endpoints: the stored-credential CRUD and the pre-browser
// paths of the credentialed-login attempt (validation and stored-credential
// fallback). The browser drive itself is covered by browserauth's live tests.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/graph"
)

// memKV is an in-memory auth.SealedKV for the credential store.
type memKV struct{ m map[string][]byte }

func (k *memKV) Set(_ context.Context, name string, v []byte) error {
	k.m[name] = append([]byte(nil), v...)
	return nil
}
func (k *memKV) Get(_ context.Context, name string) ([]byte, error) {
	v, ok := k.m[name]
	if !ok {
		return nil, graph.ErrNotFound
	}
	return v, nil
}
func (k *memKV) Delete(_ context.Context, name string) error { delete(k.m, name); return nil }

func newLoginServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := New(nil, "")
	srv.cred = auth.NewCredentialStore(&memKV{m: map[string][]byte{}})
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	return api
}

func apiDo(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	var r *http.Request
	var err error
	if body == "" {
		r, err = http.NewRequest(method, url, nil)
	} else {
		r, err = http.NewRequest(method, url, strings.NewReader(body))
	}
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, bodyString(t, res.Body)
}

func TestLoginCredentialCRUDRedactsPassword(t *testing.T) {
	api := newLoginServer(t)

	status, body := apiPost(t, api.URL+"/api/logins",
		`{"login_url":"https://App.Example.com/login","username":"alice","password":"s3cret","username_selector":"#u","password_selector":"#p"}`)
	if status != http.StatusCreated {
		t.Fatalf("save = %d: %s", status, body)
	}

	// List must never carry the password.
	_, list := apiGet(t, api.URL+"/api/logins")
	if !containsStr(list, "app.example.com") || !containsStr(list, "alice") {
		t.Fatalf("list missing host/user: %s", list)
	}
	if containsStr(list, "s3cret") {
		t.Fatalf("list leaked the password: %s", list)
	}

	// Delete by host.
	status, _ = apiDo(t, http.MethodDelete, api.URL+"/api/logins/app.example.com", "")
	if status != http.StatusOK {
		t.Fatalf("delete = %d", status)
	}
	_, list = apiGet(t, api.URL+"/api/logins")
	if containsStr(list, "app.example.com") {
		t.Fatalf("still listed after delete: %s", list)
	}
}

func TestAttemptLoginValidation(t *testing.T) {
	api := newLoginServer(t)

	// No target.
	if status, _ := apiPost(t, api.URL+"/api/logins/attempt", `{}`); status != http.StatusBadRequest {
		t.Fatalf("no target = %d", status)
	}
	// Target but no credentials and none stored.
	if status, _ := apiPost(t, api.URL+"/api/logins/attempt", `{"target":"https://t.example"}`); status != http.StatusBadRequest {
		t.Fatalf("no creds = %d", status)
	}
}

func TestAttemptLoginFallsBackToStoredCreds(t *testing.T) {
	api := newLoginServer(t)
	// Store a credential WITHOUT selectors so that, after fallback loads the
	// username/password, the attempt stops at the no-analyzer/no-selectors
	// gate (409) instead of opening a browser. Reaching 409 (not the 400 for
	// missing creds) proves the stored credentials were loaded.
	if status, body := apiPost(t, api.URL+"/api/logins",
		`{"host":"t.example","username":"alice","password":"s3cret"}`); status != http.StatusCreated {
		t.Fatalf("save = %d: %s", status, body)
	}
	status, body := apiPost(t, api.URL+"/api/logins/attempt", `{"target":"https://t.example"}`)
	if status != http.StatusConflict {
		t.Fatalf("want 409 (creds loaded, no analyzer/selectors), got %d: %s", status, body)
	}
	if !containsStr(body, "no AI is configured") {
		t.Fatalf("unexpected 409 body: %s", body)
	}
}

func TestLoginEndpointsNeedEngineWhenNoCredStore(t *testing.T) {
	srv := New(nil, "")
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	// No credential store wired (no PostgreSQL engine): CRUD is 503.
	if res, _ := apiGet(t, api.URL+"/api/logins"); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("want 503 without engine, got %d", res.StatusCode)
	}
}
