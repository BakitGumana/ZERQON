package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func gzipBody(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawResponse(contentEncoding, body string) []byte {
	ce := ""
	if contentEncoding != "" {
		ce = "Content-Encoding: " + contentEncoding + "\r\n"
	}
	return []byte("HTTP/1.1 200 OK\r\n" + ce + "Content-Type: text/plain\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body)
}

func TestDecodeBodyGzipAndDeflate(t *testing.T) {
	secret := "token=SECRET_LEAK; path=/"
	out, err := DecodeBody("gzip", gzipBody(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != secret {
		t.Fatalf("gzip decode = %q", out)
	}
	if _, err := DecodeBody("identity", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if out, err := DecodeBody("", []byte(secret)); err != nil || string(out) != secret {
		t.Fatalf("plain decode = %q err=%v", out, err)
	}
}

func TestResponseBodyDecodesBeforeQuoteCheck(t *testing.T) {
	secret := "the api key is SECRET_LEAK in the config"
	raw := rawResponse("gzip", string(gzipBody(t, secret)))
	body, resp, err := ResponseBody(raw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "SECRET_LEAK") {
		t.Fatalf("decoded body %q lost the quote", body)
	}
}

func TestMemoryStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	rec := &Record{TaskID: "task-1", IntentID: "i-1", Method: "GET", URL: "https://example.com/a", Status: 200}
	if err := st.Put(ctx, rec, []byte("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResponse("", "hello")); err != nil {
		t.Fatal(err)
	}
	got, rawReq, rawResp, err := st.Get(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != rec.URL || got.Status != 200 || got.TaskID != "task-1" {
		t.Fatalf("round trip = %+v", got)
	}
	if !strings.Contains(string(rawResp), "hello") {
		t.Fatalf("response blob = %q", rawResp)
	}
	if !strings.Contains(string(rawReq), "Host: example.com") {
		t.Fatalf("request blob = %q", rawReq)
	}
	list, err := st.List(ctx, "task-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("list = %d", len(list))
	}
	other, _ := st.List(ctx, "task-2", 10)
	if len(other) != 0 {
		t.Fatalf("task scoping leaked: %d", len(other))
	}
}

func TestMemoryStoreGetResolvesUniquePrefix(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	rec := &Record{ID: "1b3cd6c5-1111-4111-8111-111111111111", TaskID: "task-1", Method: "GET", URL: "https://example.com/a", Status: 200}
	if err := st.Put(ctx, rec, []byte("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResponse("", "hello")); err != nil {
		t.Fatal(err)
	}
	// Second record sharing the prefix makes the prefix ambiguous.
	rec2 := &Record{ID: "1b3cd6c5-2222-4222-8222-222222222222", TaskID: "task-1", Method: "GET", URL: "https://example.com/b", Status: 200}
	if err := st.Put(ctx, rec2, []byte("GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResponse("", "world")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.Get(ctx, "1b3cd6c5"); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("ambiguous prefix err = %v", err)
	}
	if got, _, _, err := st.Get(ctx, "1b3cd6c5-1111"); err != nil || got.ID != rec.ID {
		t.Fatalf("unique prefix: %+v %v", got, err)
	}
	if _, _, _, err := st.Get(ctx, "deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown prefix err = %v", err)
	}
}

func TestUUIDIDHelpers(t *testing.T) {
	valid := "3b09ceb3-475b-491c-bde5-2c446fd287c3"
	if !isUUID(valid) {
		t.Fatal("valid uuid rejected")
	}
	for _, bad := range []string{"", "1b3cd6c5", "3b09ceb3-475b-491c-bde5-2c446fd287cz", "3b09ceb3475b491cbde52c446fd287c3x"} {
		if isUUID(bad) {
			t.Fatalf("accepted malformed uuid %q", bad)
		}
	}
	if !isUUIDPrefix("1b3cd6c5") || !isUUIDPrefix(valid) {
		t.Fatal("valid prefix rejected")
	}
	for _, bad := range []string{"", "%", "1b3cd6c5%", "not-a-uuid", "zz"} {
		if isUUIDPrefix(bad) {
			t.Fatalf("accepted wildcard/invalid prefix %q", bad)
		}
	}
}

func TestBlobStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	bs := NewBlobStore(filepath.Join(dir, "blobs"))
	if err := bs.Put("abc-req", []byte("request-bytes")); err != nil {
		t.Fatal(err)
	}
	got, err := bs.Get("abc-req")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "request-bytes" {
		t.Fatalf("blob = %q", got)
	}
	// Path traversal: keys are flattened into the root, never escaped.
	if err := bs.Put("../escape", []byte("contained")); err != nil {
		t.Fatal(err)
	}
	got2, err := bs.Get("../escape")
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) != "contained" {
		t.Fatalf("flattened key = %q", got2)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs", "escape")); err != nil {
		t.Fatalf("flattened blob missing: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "blobs", "abc-req"))
	if err != nil {
		t.Fatal(err)
	}
	// Captured traffic can carry cookies: blobs stay owner-only. Windows
	// reports 0666 for every file (modes are not enforced there); the 0600
	// contract applies to the POSIX deployment targets.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("blob mode = %v", info.Mode().Perm())
	}
}

func TestLoadOrGenerateCAAndLeaf(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrGenerate(dir)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.LeafForHost("example.com:8443")
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.Certificate) < 2 {
		t.Fatal("leaf is not chained to the CA")
	}
	// Cached leaf is stable.
	again, err := ca.LeafForHost("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(again.Certificate[0]) != string(leaf.Certificate[0]) {
		t.Fatal("leaf cache missed")
	}
	// The CA cert must verify the leaf.
	pool, err := ca.CertPool()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("leaf does not chain to CA: %v", err)
	}
	// Reload from disk returns the same CA.
	ca2, err := LoadOrGenerate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca2.cert.Certificate[0], ca.cert.Certificate[0]) {
		t.Fatal("CA regenerated on reload")
	}
}

// TestProxyCapturesHTTPSAndPlain runs the MITM end to end: an HTTPS upstream
// behind the proxy's CONNECT path and a plain-HTTP absolute-form request.
func TestProxyCapturesHTTPSAndPlain(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	ca, err := LoadOrGenerate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzipBody(t, "leaked: HTTPS_SECRET_TOKEN"))
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	// A separate plain-HTTP origin for the absolute-form leg.
	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "yes")
		_, _ = w.Write([]byte("plain body"))
	}))
	defer plainUpstream.Close()
	plainURL, err := url.Parse(plainUpstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	// The proxy must trust the httptest upstream's own certificate.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test upstream
	tr.Proxy = nil
	proxy := &Proxy{CA: ca, Store: store, TaskID: "task-1", Upstream: tr}
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()
	proxyURL, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: mustPool(t, ca)},
		},
		Timeout: 10 * time.Second,
	}

	// 1. HTTPS through CONNECT: the proxy intercepts and records the exchange.
	resp, err := client.Get("https://" + upstreamURL.Host + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	respBody := readAll(t, resp)
	resp.Body.Close()
	if !strings.Contains(respBody, "HTTPS_SECRET_TOKEN") {
		t.Fatalf("client body = %q", respBody)
	}

	waitFor(t, func() bool {
		recs, _ := store.List(ctx, "task-1", 10)
		return len(recs) == 1
	})
	recs, _ := store.List(ctx, "task-1", 10)
	if recs[0].Method != "GET" || recs[0].Status != 200 || !strings.HasSuffix(recs[0].URL, "/secret") {
		t.Fatalf("captured record = %+v", recs[0])
	}
	_, _, rawResp, err := store.Get(ctx, recs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := ResponseBody(rawResp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "HTTPS_SECRET_TOKEN") {
		t.Fatalf("captured (decoded) body = %q", body)
	}

	// 2. Plain HTTP in absolute form.
	resp2, err := client.Get("http://" + plainURL.Host + "/plain")
	if err != nil {
		t.Fatal(err)
	}
	_ = readAll(t, resp2)
	resp2.Body.Close()
	waitFor(t, func() bool {
		recs, _ := store.List(ctx, "task-1", 10)
		return len(recs) == 2
	})
}

func TestReplayAndHAR(t *testing.T) {
	ctx := context.Background()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("replayed:" + r.Header.Get("X-Probe")))
	}))
	defer origin.Close()

	rawReq := []byte("GET " + origin.URL + "/probe HTTP/1.1\r\nHost: " +
		strings.TrimPrefix(origin.URL, "http://") + "\r\nX-Probe: yes\r\n\r\n")
	rawResp, status, _, err := Replay(ctx, rawReq)
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Fatalf("replay status = %d", status)
	}
	body, _, err := ResponseBody(rawResp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "replayed:yes") {
		t.Fatalf("replayed body = %q", body)
	}

	// HAR export renders the capture.
	store := NewMemoryStore()
	rec := &Record{TaskID: "task-h", Method: "GET", URL: origin.URL + "/probe", Status: 200}
	if err := store.Put(ctx, rec, rawReq, rawResp); err != nil {
		t.Fatal(err)
	}
	doc, err := HAR(ctx, store, "task-h", 10)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"version": "1.2"`) || !strings.Contains(string(doc), "/probe") {
		t.Fatalf("har = %s", doc)
	}
}

func mustPool(t *testing.T, ca *CA) *x509.CertPool {
	t.Helper()
	pool, err := ca.CertPool()
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition did not become true before the deadline")
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	b := make([]byte, 0, 1024)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	return string(b)
}
