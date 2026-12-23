package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	webembed "github.com/IloveSinigang666/zerqon/web"
)

// hardenedServer builds a token-protected server over an empty store.
func hardenedServer(t *testing.T) (*Server, string) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "harden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	const tok = "test-token-123"
	srv := NewWithToken(st, "", tok)
	return srv, tok
}

// TestDriveByCSRFRejected: a cross-origin form/text POST (the classic CSRF,
// no preflight possible) is rejected — by Origin, by content type, and by
// the missing token. Any one of the three layers is enough.
func TestDriveByCSRFRejected(t *testing.T) {
	srv, _ := hardenedServer(t)
	h := srv.Handler()

	// text/plain cross-origin POST (no preflight possible) with permission
	body := `{"target":"https://victim.example","mode":"aggressive","permission":true,"auth_enabled":true}`
	req := httptest.NewRequest("POST", "/api/scans", strings.NewReader(body))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType && rec.Code != http.StatusForbidden {
		t.Fatalf("drive-by scan POST must be rejected, got %d: %s", rec.Code, rec.Body.String())
	}

	// same but with JSON content type and a foreign Origin: Origin layer
	req2 := httptest.NewRequest("POST", "/api/scans", strings.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Origin", "https://evil.example")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("foreign Origin must be rejected, got %d", rec2.Code)
	}

	// no scan was started
	if len(srv.live) != 0 {
		t.Errorf("no scan may start from a rejected request")
	}
}

// TestTokenRequiredOnAPI: with a token configured, API requests without it
// are 403 — including from same-origin-looking clients.
func TestTokenRequiredOnAPI(t *testing.T) {
	srv, tok := hardenedServer(t)
	h := srv.Handler()

	req := httptest.NewRequest("GET", "/api/scans", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("API without token must be 403, got %d", rec.Code)
	}

	// with the token (header): allowed
	req2 := httptest.NewRequest("GET", "/api/scans", nil)
	req2.Header.Set("X-Zerqon-Token", tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("API with token must pass, got %d", rec2.Code)
	}

	// with the token (query param): allowed
	req3 := httptest.NewRequest("GET", "/api/scans?zerqon_token="+tok, nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("API with query token must pass, got %d", rec3.Code)
	}

	// wrong token: rejected
	req4 := httptest.NewRequest("GET", "/api/scans?zerqon_token=wrong", nil)
	req4.Header.Set("X-Zerqon-Token", "wrong")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("wrong token must be 403, got %d", rec4.Code)
	}
}

// TestWSTokenCheck: the WS handshake upgrades to GET with
// Connection: Upgrade — the token middleware must accept token-bearing
// handshakes and reject bare ones (the upgrade itself fails without a real
// WS client, but the auth layer runs first either way).
func TestWSTokenCheck(t *testing.T) {
	srv, tok := hardenedServer(t)
	h := srv.Handler()

	mk := func(withToken bool) *http.Request {
		req := httptest.NewRequest("GET", "/api/scans/some-id/events", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		if withToken {
			req.Header.Set("X-Zerqon-Token", tok)
		}
		return req
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mk(false))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("WS handshake without token must be 403, got %d", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, mk(true))
	if rec2.Code == http.StatusForbidden {
		t.Fatalf("WS handshake with token must pass the auth layer, got %d", rec2.Code)
	}
}

// TestStaticGetsTokenInjected: the served index.html must contain the
// per-launch token so the real console can authenticate.
func TestStaticGetsTokenInjected(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><html><head></head><body></body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "tok.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewWithToken(st, dir, "injected-token-abc")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 {
		t.Fatalf("index must be served, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "injected-token-abc") {
		t.Error("served index.html must contain the per-launch token")
	}
}

// TestStaticEmbeddedFallback: with no Static directory the server serves
// the binary's embedded UI (skipped when this tree has no built dist, e.g.
// a fresh clone before `npm --prefix web run build`).
func TestStaticEmbeddedFallback(t *testing.T) {
	if _, ok := webembed.UI(); !ok {
		t.Skip("no built console UI embedded in this tree")
	}
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "embed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewWithToken(st, "", "embed-token-xyz")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 {
		t.Fatalf("embedded index must be served, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "embed-token-xyz") {
		t.Error("the embedded index must get the per-launch token injected")
	}
	// An ASSET must serve as JavaScript, not the SPA-fallback index.html: a
	// leading-slash fs path bug served HTML inside <script> and blanked the
	// whole console.
	index, ok := webembed.IndexHTML()
	if !ok {
		t.Skip("no built console UI embedded in this tree")
	}
	m := regexp.MustCompile(`assets/index-([^"]+)\.js`).FindSubmatch(index)
	if m == nil {
		t.Fatal("the built index.html references no JS bundle")
	}
	asset := "assets/index-" + string(m[1]) + ".js"
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, httptest.NewRequest("GET", "/"+asset, nil))
	if recA.Code != 200 {
		t.Fatalf("embedded asset must be served, got %d", recA.Code)
	}
	ct := recA.Header().Get("Content-Type")
	if strings.Contains(ct, "text/html") {
		t.Fatalf("the asset was served as HTML (SPA fallback): %s", ct)
	}
}

// TestNoTokenConfiguredMeansOpenAPILayer: tests pass an empty token — the
// middleware then skips the token check (the Origin layer still runs).
func TestNoTokenConfiguredMeansOpenAPILayer(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "notok.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	h := srv.Handler()

	req := httptest.NewRequest("GET", "/api/scans", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("empty-token server (tests) must not require the token, got %d", rec.Code)
	}
}
