package traffic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Captures are stored in origin form: replay needs the recorded URL.
func TestReplayWithOriginFormCapture(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte("path=" + r.URL.Path))
	}))
	defer srv.Close()
	raw := []byte("GET /x HTTP/1.1\r\nHost: vhost.example.test\r\n\r\n")
	if _, _, _, err := Replay(context.Background(), raw); err == nil {
		t.Fatal("origin form without a recorded URL has no target")
	}
	resp, status, _, err := ReplayWith(context.Background(), raw, ReplayOptions{URL: srv.URL + "/other"})
	if err != nil || status != 200 || !strings.Contains(string(resp), "path=/x") {
		t.Fatalf("status=%d err=%v resp=%s", status, err, resp)
	}
	if gotHost != "vhost.example.test" {
		t.Fatalf("captured Host header lost: %q", gotHost)
	}
}

func TestReplayTLSVerificationIsOptIn(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	raw := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, _, _, err := ReplayWith(context.Background(), raw, ReplayOptions{URL: srv.URL}); err == nil {
		t.Fatal("an untrusted certificate must fail by default")
	}
	if _, _, _, err := ReplayWith(context.Background(), raw, ReplayOptions{URL: srv.URL, Insecure: true}); err != nil {
		t.Fatal(err)
	}
}

func TestReplayNeverDialsMetadata(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	raw := []byte("GET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
	if _, _, _, err := Replay(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("metadata must be denied, got %v", err)
	}
}
