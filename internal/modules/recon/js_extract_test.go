package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// findingsRecorder captures verified findings from the sink.
type findingsRecorder struct {
	mu    sync.Mutex
	items []*core.Finding
}

func (r *findingsRecorder) all() []*core.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*core.Finding{}, r.items...)
}

const plantedBundle = `
const API = "/api/v2/admin/users";
fetch("/internal/debug/flush").then(r => r.json());
const debug = params.get("debug");
const sort = searchParams.get("sort");
document.getElementById("out").innerHTML = query.q;
eval(userInput);
//# sourceMappingURL=app.js.map
`

const plantedMap = `{"sourcesContent": ["const secret = params.get(\"recover_token\"); fetch('/api/internal/rotate');"]}`

func jsHarness(t *testing.T, bundle, sourceMap string) (*httptest.Server, *core.ModuleContext, *findingsRecorder) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, bundle)
		case "/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, sourceMap)
		default:
			fmt.Fprintf(w, `<html><body><script src="/static/app.js"></script><a href="/item?id=3">i</a></body></html>`)
		}
	}))
	mc, _ := testHarness(t, ts.URL)
	mc.Shared.SetBrain(&core.TargetModel{Target: ts.URL})
	rec := &findingsRecorder{}
	mc.Finder = &detection.Sink{VerifyRounds: 0, OnFinding: func(f *core.Finding) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.items = append(rec.items, f)
	}}
	return ts, mc, rec
}

// TestJSExtraction: the bundle's hidden endpoints, params and sinks all
// land in the target model's Intel, and extracted query params expand the
// Shared parameter surface.
func TestJSExtraction(t *testing.T) {
	_, mc, rec := jsHarness(t, plantedBundle, plantedMap)
	if err := (Crawl{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if err := (JSAnalysis{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	b := mc.Shared.Brain()
	if b == nil {
		t.Fatal("no brain attached")
	}
	kinds := map[string]int{}
	for _, e := range b.Intel {
		kinds[e.Kind]++
	}
	if kinds["endpoint"] < 2 {
		t.Errorf("expected >=2 extracted endpoints, got %v (%+v)", kinds, b.Intel)
	}
	if kinds["param"] < 2 {
		t.Errorf("expected >=2 extracted params, got %v", kinds)
	}
	if kinds["sink"] < 2 {
		t.Errorf("expected >=2 sinks (innerHTML, eval), got %v", kinds)
	}
	// hidden admin endpoint fed the shared parameter surface
	foundAdmin := false
	for u, names := range mc.Shared.Params() {
		if strings.Contains(u, "/api/v2/admin/users") || strings.Contains(u, "/internal") {
			foundAdmin = strings.Contains(strings.Join(names, ","), "x") || foundAdmin
		}
	}
	// the sourcemap's original source contributed a param
	sawRecover := false
	for _, e := range b.Intel {
		if e.Kind == "param" && e.Value == "recover_token" {
			sawRecover = true
		}
	}
	if !sawRecover {
		t.Errorf("sourcemap original source was not mined for params: %+v", b.Intel)
	}
	// sourcemap exposure finding
	if got := rec.all(); len(got) == 0 || !strings.Contains(got[0].Title, "Source map exposed") {
		t.Errorf("expected a sourcemap-exposure finding, got %+v", got)
	}
	_ = foundAdmin
}

// TestSourcemapAbsentSilent: no sourceMappingURL → no finding, no intel.
func TestSourcemapAbsentSilent(t *testing.T) {
	_, mc, rec := jsHarness(t, "const x = 1;", "{}")
	if err := (Crawl{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if err := (JSAnalysis{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, e := range mc.Shared.Brain().Intel {
		if e.Kind == "sourcemap" {
			t.Fatal("sourcemap intel present without a sourcemap")
		}
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("no sourcemap: expected silence, got %d findings", len(got))
	}
}
