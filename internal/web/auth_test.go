package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// TestAuthTestEndpoint verifies the Settings "Test login" button's
// endpoint: form login against a mock login page reports logged_in, and
// wrong credentials report honestly.
func TestAuthTestEndpoint(t *testing.T) {
	var goodUser, goodPass = "admin", "s3cret"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			r.ParseForm()
			if r.FormValue("user") == goodUser && r.FormValue("pass") == goodPass {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
				http.Redirect(w, r, "/dash", http.StatusFound)
				return
			}
			w.WriteHeader(200)
			w.Write([]byte(`<form method="post" action="/login"><input name="user"><input type="password" name="pass"></form>`))
		case r.URL.Path == "/login":
			w.Write([]byte(`<form method="post" action="/login"><input name="user"><input type="password" name="pass"></form>`))
		case r.URL.Path == "/dash":
			w.Write([]byte("<html><body><h1>Dashboard</h1></body></html>"))
		default:
			w.Write([]byte("<html><body>shop</body></html>"))
		}
	}))
	defer app.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")

	post := func(user, pass string) core.AuthModel {
		body, _ := json.Marshal(map[string]string{
			"target": app.URL, "auth_login_url": app.URL + "/login",
			"auth_username": user, "auth_password": pass,
		})
		req := httptest.NewRequest("POST", "/api/auth/test", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var m core.AuthModel
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return m
	}

	// correct credentials: logged in
	ok := post(goodUser, goodPass)
	if !ok.LoggedIn {
		t.Errorf("good credentials reported not logged in: %s", ok.Notes)
	}
	// wrong credentials: honest negative
	bad := post(goodUser, "wrong")
	if bad.LoggedIn {
		t.Error("wrong credentials reported as logged in")
	}
	if !strings.Contains(bad.Notes, "login") {
		t.Errorf("notes should mention the login attempt: %q", bad.Notes)
	}
}
