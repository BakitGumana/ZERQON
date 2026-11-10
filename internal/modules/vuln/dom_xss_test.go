package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDOMXSSParamSink is the main path: ?q= flows into innerHTML. The
// canary must EXECUTE (set a window marker), not merely reflect. Skips
// when no Chrome/Edge is installed.
func TestDOMXSSParamSink(t *testing.T) {
	if _, ok := browserExecPath(); !ok {
		t.Skip("no Chrome/Edge installed")
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><div id="out"></div><script>
			var q = new URLSearchParams(location.search).get("q") || "";
			document.getElementById("out").innerHTML = q;
		</script></body></html>`)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")

	if err := (DOMXSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a DOM XSS finding from the innerHTML sink")
	}
	if !strings.Contains(got[0].Title, "DOM-based XSS") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestDOMXSSSafePage verifies a page without sinks produces no findings.
func TestDOMXSSSafePage(t *testing.T) {
	if _, ok := browserExecPath(); !ok {
		t.Skip("no Chrome/Edge installed")
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><script>var x = 1;</script></body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")

	if err := (DOMXSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("safe page should produce no findings, got %d", len(got))
	}
}
