package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// TestCharSurvival unit-checks the noticing layer: only content the
// canary INTRODUCED over the marker-only baseline counts, so the page's
// own <p> markup never pollutes the profile.
func TestCharSurvival(t *testing.T) {
	baseline := `<html><body><p>value:  rmwcanary</p></body></html>`
	canary := `<html><body><p>value: &lt;script&gt; &quot; &#39; ok() rmwcanary</p></body></html>`
	survived, stripped, encoded := detection.CharSurvivalDiff(baseline, canary, detection.CharCanary, "rmwcanary")
	if !strings.Contains(survived, "(") || !strings.Contains(survived, ")") {
		t.Errorf("() should survive: %q", survived)
	}
	if !strings.Contains(stripped, "\\") {
		t.Errorf("backslash should be stripped: %q", stripped)
	}
	if encoded['\''] != "&#39;" {
		t.Errorf("' encoded as %q, want &#39;", encoded['\''])
	}
	if encoded['<'] != "&lt;" {
		t.Errorf("< encoded as %q, want &lt;", encoded['<'])
	}
	// the page's own <p> tag existed in both regions: < must NOT be raw
	if strings.Contains(survived, "<") {
		t.Errorf("< must not count as survived from page markup: %q", survived)
	}
}

// TestAdaptiveVariantsRespectFilter: the mutation layer only proposes
// payloads built from surviving characters.
func TestAdaptiveVariantsRespectFilter(t *testing.T) {
	// quotes stripped, < and > survive → html context variants must not
	// contain quotes
	variants := adaptiveVariants("html", "<>/ ", "", "M")
	for _, v := range variants {
		if strings.ContainsAny(v, "'\"") {
			t.Errorf("variant uses a stripped quote: %q", v)
		}
		if !strings.Contains(v, "M") {
			t.Errorf("variant lost the marker: %q", v)
		}
	}
	// no quotes, no angle brackets → attribute context yields nothing
	if got := adaptiveVariants("attribute", "", "'\"<>", "M"); len(got) != 0 {
		t.Errorf("expected no variants when everything is filtered, got %v", got)
	}
	// script context with only a backtick surviving → JS-string breakout
	got := adaptiveVariants("script", "`", "'\"</>", "M")
	if len(got) != 1 || !strings.HasPrefix(got[0], "`;") {
		t.Errorf("script breakout via backtick expected, got %v", got)
	}
}

// TestXSSAdaptsToStripping: a server that strips > but keeps < (a real
// filter shape) is still exploitable with an unclosed tag — the fixed
// variant list never tried it.
func TestXSSAdaptsToStripping(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// strip > entirely, reflect everything else raw
		q = strings.ReplaceAll(q, ">", "")
		w.Write([]byte("<html><body>q = " + q + "</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "q")
	if err := (XSS{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("unclosed-tag breakout should be found by the adaptive loop")
	}
}

// TestInjectionNumericBoolean: a target that strips ALL quotes still has
// SQLi through numeric context — the adaptive loop must find it via the
// numeric boolean pair the old fixed list never sent.
func TestInjectionNumericBoolean(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.ReplaceAll(r.URL.Query().Get("id"), "'", "")
		id = strings.ReplaceAll(id, "\"", "")
		switch {
		case strings.Contains(id, "AND 1=1"), strings.Contains(id, "OR '1'='1"), strings.Contains(id, "OR 1=1"):
			w.Write([]byte("<html><body><h1>Items</h1><ul><li>Item 1</li><li>Item 2</li><li>Item 3</li></ul></body></html>"))
		case strings.Contains(id, "AND 1=2"), strings.Contains(id, "OR '1'='2"), strings.Contains(id, "OR 1=2"):
			w.Write([]byte("<html><body><h1>Items</h1><p>no rows</p></body></html>"))
		default:
			fmt.Fprintf(w, "<html><body><h1>Items</h1><ul><li>Item %s</li></ul></body></html>", id)
		}
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("numeric boolean SQLi should be found when all quotes are stripped")
	}
	if !strings.Contains(got[0].Title, "boolean-based") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestSSTIDetected: a Jinja-style target renders {{7*'7'}} as 7777777 —
// the SSTI module must report it; a literal-reflection target must not.
func TestSSTIDetected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tpl := r.URL.Query().Get("tpl")
		if tpl == "{{7*'7'}}" {
			fmt.Fprint(w, "<html><body>hello 7777777 world</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>hello %s world</body></html>", tpl)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddParams(ts.URL+"/", "tpl")
	if err := (SSTI{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 SSTI finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Title, "jinja2/twig") {
		t.Errorf("title = %q", got[0].Title)
	}

	// literal reflection (safe) must NOT be flagged
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>hello %s world</body></html>", r.URL.Query().Get("tpl"))
	}))
	defer ts2.Close()
	mc2, rec2 := vulnHarness(t, ts2.URL)
	mc2.Shared.AddParams(ts2.URL+"/", "tpl")
	if err := (SSTI{}).Run(context.Background(), mc2); err != nil {
		t.Fatal(err)
	}
	if got2 := rec2.all(); len(got2) != 0 {
		t.Fatalf("literal reflection must not be SSTI, got %d findings", len(got2))
	}
}
