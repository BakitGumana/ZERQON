package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebSearchParsesResults(t *testing.T) {
	page := `<html><body>
<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fcve.example%2F1234">CVE&#45;1234 details</a>
<a class="result__a" href="https://docs.example/guide"><b>Exploit</b> guide</a>
</body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.FormValue("q") != "cve-1234 exploit" {
			t.Errorf("unexpected request: %s %s", r.Method, r.FormValue("q"))
		}
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	// The tool dials a fixed upstream; point the client's transport at the
	// test server by overriding its URL resolution via a redirecting client.
	tool := &WebSearch{Client: &http.Client{Transport: rewriteTransport{srv.URL}}}
	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"cve-1234 exploit","results":2}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "https://cve.example/1234") {
		t.Fatalf("uddg unwrap failed: %s", out)
	}
	if !strings.Contains(out, "Exploit guide") || strings.Contains(out, "<b>") {
		t.Fatalf("title stripping failed: %s", out)
	}
	if !strings.Contains(res.Summary, "2 results") {
		t.Fatalf("summary: %s", res.Summary)
	}
}

func TestWebSearchNoResultsIsHonest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>nothing here</html>"))
	}))
	defer srv.Close()
	tool := &WebSearch{Client: &http.Client{Transport: rewriteTransport{srv.URL}}}
	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "no results parsed") {
		t.Fatalf("output: %s", res.Output)
	}
}

func TestWebSearchRequiresQuery(t *testing.T) {
	if _, err := (&WebSearch{}).Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("empty query must fail")
	}
}

func TestWebSearchCapsResults(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 20; i++ {
		many.WriteString(`<a class="result__a" href="https://x.example/r">r</a>`)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(many.String()))
	}))
	defer srv.Close()
	tool := &WebSearch{Client: &http.Client{Transport: rewriteTransport{srv.URL}}}
	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"x","results":50}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(res.Output), "https://x.example"); got != maxResults {
		t.Fatalf("results: %d want %d", got, maxResults)
	}
}

// rewriteTransport sends every request to the test server (the tool's
// upstream URL is fixed).
type rewriteTransport struct{ base string }

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req2 := req.Clone(req.Context())
	req2.URL.Scheme = "http"
	req2.URL.Host = strings.TrimPrefix(t.base, "http://")
	return http.DefaultTransport.RoundTrip(req2)
}
