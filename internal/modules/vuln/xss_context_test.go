package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestXSSHTMLContext verifies a raw body reflection produces an html-context
// finding with the breakout present.
func TestXSSHTMLContext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// raw (unescaped) reflection in the body
		_, _ = w.Write([]byte("<html><body>q = " + r.URL.Query().Get("q") + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an html-context XSS finding")
	}
	if !strings.Contains(got[0].Title, "html context") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestXSSAttributeContext verifies reflection inside an attribute value gets
// the attribute breakout (">…) and is reported as attribute context.
func TestXSSAttributeContext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// raw (unescaped) reflection inside a quoted attribute
		_, _ = w.Write([]byte(`<html><body><input value="` + q + `"></body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an attribute-context XSS finding")
	}
	if !strings.Contains(got[0].Title, "attribute context") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestXSSScriptContext verifies reflection inside a <script> block gets the
// script breakout.
func TestXSSScriptContext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		_, _ = w.Write([]byte(`<html><body><script>var q = "` + q + `";</script></body></html>`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a script-context XSS finding")
	}
	if !strings.Contains(got[0].Title, "script context") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestXSSEncodedPageIsSilent verifies an HTML-escaping page (safe) produces
// no findings: the marker reflects but every breakout stays escaped.
func TestXSSEncodedPageIsSilent(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, "<", "&lt;")
		q = strings.ReplaceAll(q, ">", "&gt;")
		q = strings.ReplaceAll(q, `"`, "&#34;")
		_, _ = w.Write([]byte("<html><body>q = " + q + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("escaped page must not produce findings, got %d", len(got))
	}
}

// TestXSSEvasionRound verifies a filter that strips lowercase <img>/<svg>
// payloads but allows mixed-case still gets caught by the evasion round.
func TestXSSEvasionRound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// naive filter: strips exact lowercase <img and <script only
		q = strings.ReplaceAll(q, "<img", "")
		q = strings.ReplaceAll(q, "<script", "")
		_, _ = w.Write([]byte("<html><body>q = " + q + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected the evasion round to catch the naive filter")
	}
}

// TestXSSFormPost verifies POST forms discovered by the crawler are probed.
func TestXSSFormPost(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			_, _ = w.Write([]byte(`<html><body><form method="post"></form></body></html>`))
			return
		}
		_ = r.ParseForm()
		_, _ = w.Write([]byte("<html><body>q = " + r.FormValue("q") + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddForm(ts.URL+"/search", "q", "page")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a finding through the POST form")
	}
	if !strings.Contains(got[0].Title, "html context") {
		t.Errorf("title=%q", got[0].Title)
	}
}
