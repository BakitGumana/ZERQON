package vuln

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// testWriter is a small builder over http.ResponseWriter for tests.
type testWriter struct{ w http.ResponseWriter }

func (x testWriter) Header(k, v string) { x.w.Header().Set(k, v) }
func (x testWriter) Body(s string)      { _, _ = x.w.Write([]byte(s)) }

func plainServer(t *testing.T, fn func(testWriter)) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fn(testWriter{w})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func context1() context.Context { return context.Background() }

// hs256Token builds a JWT signed with the given secret.
func hs256Token(secret string) string {
	b64 := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := b64(map[string]string{"alg": "HS256", "typ": "JWT"})
	claims := b64(map[string]any{"sub": "user1", "exp": 1893456000})
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(head + "." + claims))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return head + "." + claims + "." + sig
}
