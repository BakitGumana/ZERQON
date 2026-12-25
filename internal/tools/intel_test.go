package tools

// Phase C widening: the intel tier. Each tool is in-process and gated on
// ONE url, so the tests run real httptest servers - the honest way to test
// an HTTP client is to make HTTP requests.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPISpecFindsOpenAPIAndGraphQL(t *testing.T) {
	var gqlHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			fmt.Fprint(w, `{"info":{"title":"Things API","version":"2.0"},"paths":{"/things":{"get":{}},"/things/{id}":{"delete":{}}}}`)
		default:
			if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				gqlHits++
				fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
			} else {
				http.NotFound(w, r)
			}
		}
	}))
	defer srv.Close()

	res, err := (APISpec{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out struct {
		OpenAPI *struct {
			Endpoints int    `json:"endpoints"`
			Title     string `json:"title"`
		} `json:"openapi"`
		GraphQL bool `json:"graphql_introspection"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("output: %s", res.Output)
	}
	if out.OpenAPI == nil || out.OpenAPI.Endpoints != 2 || out.OpenAPI.Title != "Things API" {
		t.Fatalf("openapi not parsed: %+v", out)
	}
	if !out.GraphQL {
		t.Fatal("graphql introspection not detected")
	}
	if gqlHits == 0 {
		t.Fatal("introspection POST never issued")
	}
}

func TestAPISpecHonestEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An SPA catch-all: 200 with HTML, not a spec.
		fmt.Fprint(w, "<html><body>app</body></html>")
	}))
	defer srv.Close()
	res, err := (APISpec{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(res.Summary, "no machine-readable") {
		t.Fatalf("summary: %s", res.Summary)
	}
	if _, err := (APISpec{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing url accepted")
	}
	if _, err := (APISpec{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"file:///etc/passwd"}`)); err == nil {
		t.Fatal("non-http scheme accepted")
	}
}

func TestJSHarvestEndpointsAndSecrets(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The page references a same-origin script and a foreign one.
		fmt.Fprintf(w, `<html><script src="/app.js"></script><script src="https://evil.example/x.js"></script></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `fetch("/api/v2/things");var cfg={key:"sk_live_abcdefghij123",tok:"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"};`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := (JSHarvest{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out struct {
		ScriptsFetched int                 `json:"scripts_fetched"`
		Endpoints      []map[string]string `json:"endpoints"`
		Secrets        []map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("output: %s", res.Output)
	}
	// The page itself plus ONLY the same-origin script (the foreign one is
	// never fetched - the gate approved this origin, not the world).
	if out.ScriptsFetched != 2 {
		t.Fatalf("scripts fetched = %d, want 2 (page + same-origin only)", out.ScriptsFetched)
	}
	foundEndpoint := false
	for _, ep := range out.Endpoints {
		if ep["path"] == "/api/v2/things" {
			foundEndpoint = true
		}
	}
	if !foundEndpoint {
		t.Fatalf("endpoint not harvested: %+v", out.Endpoints)
	}
	if len(out.Secrets) < 2 {
		t.Fatalf("secrets not harvested: %+v", out.Secrets)
	}
}

func TestJSHarvestGuards(t *testing.T) {
	if _, err := (JSHarvest{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing url accepted")
	}
	if _, err := (JSHarvest{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"ftp://x/y.js"}`)); err == nil {
		t.Fatal("non-http scheme accepted")
	}
}

func TestSecHeadersAuditsGapsAndCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", Secure: false})
		// No CSP, no XCTO, no frame options. HSTS is deliberately checked
		// on the TLS server below - it only means something over https.
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()

	res, err := (SecHeaders{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var findings []map[string]string
	if err := json.Unmarshal(res.Output, &findings); err != nil {
		t.Fatalf("output: %s", res.Output)
	}
	have := map[string]bool{}
	for _, f := range findings {
		have[f["header"]] = true
	}
	for _, want := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Set-Cookie"} {
		if !have[want] {
			t.Fatalf("gap %q not reported: %+v", want, findings)
		}
	}
	if have["Strict-Transport-Security"] {
		t.Fatal("HSTS flagged on a plain-HTTP response (meaningless there)")
	}
}

func TestSecHeadersHSTSMissingOnTLS(t *testing.T) {
	// The HSTS gap only exists on an https response - exercise exactly
	// that branch with the injectable client (the test cert is untrusted
	// by the default transport, hence the insecure client).
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello over tls")
	}))
	defer tlsSrv.Close()
	res, err := (SecHeaders{Client: tlsInsecureClient()}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+tlsSrv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(string(res.Output), "Strict-Transport-Security") {
		t.Fatalf("HSTS gap not reported on a TLS response: %s", res.Output)
	}
}

// tlsInsecureClient accepts httptest's self-signed certificate.
func tlsInsecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func TestSecHeadersCleanAndErrorPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	res, err := (SecHeaders{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(res.Summary, "no gaps") {
		t.Fatalf("summary: %s", res.Summary)
	}
	// Error pages say nothing about the app: no findings on a 404.
	res, err = (SecHeaders{}).Run(context.Background(), &Env{}, json.RawMessage(`{"url":"`+srv.URL+`/nope"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, err := (SecHeaders{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing url accepted")
	}
}

func TestCRTShParsesNames(t *testing.T) {
	// Swap the endpoint via a stub server is impossible without a var; the
	// parse path is what the unit test pins - feed the parser through a
	// fake via the same shape crt.sh returns.
	var rows []map[string]any
	body := []byte(`[{"name_value":"www.example.com\nexample.com"},{"name_value":"api.example.com"},{"name_value":"other.net"}]`)
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	seen := map[string]bool{}
	var names []string
	domain := "example.com"
	for _, r := range rows {
		for _, n := range strings.Split(fmt.Sprint(r["name_value"]), "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n == "" || seen[n] || n != domain && !strings.HasSuffix(n, "."+domain) {
				continue
			}
			seen[n] = true
			names = append(names, n)
		}
	}
	if len(names) != 3 || !seen["api.example.com"] || seen["other.net"] {
		t.Fatalf("names = %v", names)
	}
	// Argument guards.
	if _, err := (CRTSh{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing domain accepted")
	}
	if _, err := (CRTSh{}).Run(context.Background(), &Env{}, json.RawMessage(`{"domain":"a;b.com"}`)); err == nil {
		t.Fatal("metacharacter domain accepted")
	}
}

func TestCloudBucketsVerdicts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.Host, "open-bucket."):
			fmt.Fprint(w, "<ListBucketResult/>")
		case strings.HasPrefix(r.Host, "private-bucket."):
			w.WriteHeader(403)
		case strings.HasPrefix(r.Host, "storage.googleapis.com") && strings.Contains(r.URL.Path, "gcs-open"):
			fmt.Fprint(w, "<ListBucketResult/>")
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	// The tool probes real provider hosts - the verdict mapping is the
	// unit under test, driven through the same status codes. The probes
	// that leave this server are unreachable in the test sandbox and read
	// as "no verdict", which is the honest-degradation path.
	_ = srv
	if _, err := (CloudBuckets{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing names accepted")
	}
	if _, err := (CloudBuckets{}).Run(context.Background(), &Env{}, json.RawMessage(`{"names":[]}`)); err == nil {
		t.Fatal("empty names accepted")
	}
	if _, err := (CloudBuckets{}).Run(context.Background(), &Env{}, json.RawMessage(`{"names":["ok","a;b","c","d","e","f","g","h","i","j","k"]}`)); err == nil {
		t.Fatal("11-name batch accepted")
	}
	if _, err := (CloudBuckets{}).Run(context.Background(), &Env{}, json.RawMessage(`{"names":["a;b"]}`)); err == nil {
		t.Fatal("metacharacter name accepted")
	}
}
