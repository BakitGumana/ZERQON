package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func seedParam(mc *core.ModuleContext, u, name string) {
	mc.Shared.AddParams(u, name)
}

func TestInjectionErrorBased(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") || strings.Contains(id, `"`) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("<html><body>Warning: mysqli_query(): You have an error in your SQL syntax near " + id + "</body></html>"))
			return
		}
		_, _ = w.Write([]byte("<html><body><h1>Items</h1><ul><li>Item " + id + "</li></ul></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an error-based SQLi finding")
	}
	f := got[0]
	if f.Verdict != core.VerdictVulnerable || f.Severity != core.SevCritical {
		t.Errorf("verdict=%s sev=%s conf=%.2f", f.Verdict, f.Severity, f.Confidence)
	}
	if f.Confidence < 0.85 {
		t.Errorf("confidence %.2f below vulnerable bar", f.Confidence)
	}
}

func TestInjectionBooleanBased(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "OR '1'='1"):
			_, _ = w.Write([]byte("<html><body><h1>Items</h1><ul><li>Item 1</li><li>Item 2</li><li>Item 3</li></ul></body></html>"))
		case strings.Contains(id, "OR '1'='2"):
			_, _ = w.Write([]byte("<html><body><h1>Query failed: no rows returned at all</h1></body></html>"))
		case strings.Contains(id, "'"):
			_, _ = w.Write([]byte("<html><body><h1>Items</h1><ul><li>Item " + id + "</li></ul></body></html>"))
		default:
			_, _ = w.Write([]byte("<html><body><h1>Items</h1><ul><li>Item 1</li></ul></body></html>"))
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
		t.Fatal("expected a boolean-based SQLi finding")
	}
	if !strings.Contains(got[0].Title, "boolean-based") {
		t.Errorf("title=%s", got[0].Title)
	}
	if got[0].Verdict == core.VerdictInconclusive {
		t.Errorf("reproducible boolean split should not be inconclusive (%.2f)", got[0].Confidence)
	}
}

func TestInjectionTimeBased(t *testing.T) {
	// a REAL sleep oracle: the server sleeps exactly the requested amount
	// (parsed from the payload), so the dose-response gate sees 1s, 1s,
	// then ~2s on the doubled dose — the delay SCALES.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if n := parseSleep(id); n > 0 {
			time.Sleep(time.Duration(n) * time.Second)
		}
		_, _ = w.Write([]byte("<html><body><ul><li>Item 1</li></ul></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 || !strings.Contains(got[0].Title, "time-based") {
		t.Fatalf("expected time-based finding, got %+v", got)
	}
	if got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("dose-response confirmed: verdict=%s", got[0].Verdict)
	}
}

func TestInjectionTimeNoiseSuppressed(t *testing.T) {
	// the false-positive shape from the live auditor scan: the endpoint
	// answers SLOWLY whenever the payload carries a sleep marker but the
	// delay is CONSTANT — it does not scale with the requested dose. Two
	// slow rounds used to read as a critical time oracle; the dose-response
	// gate must suppress it.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "SLEEP") || strings.Contains(id, "pg_sleep") || strings.Contains(id, "WAITFOR") {
			time.Sleep(1200 * time.Millisecond) // constant, dose-independent
		}
		_, _ = w.Write([]byte("<html><body><ul><li>Item 1</li></ul></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.all() {
		if strings.Contains(f.Title, "time-based") {
			t.Errorf("constant non-scaling delay must be suppressed, got: %s (%s)", f.Title, f.Verdict)
		}
	}
}

// parseSleep extracts the requested sleep seconds from a payload (the
// simulation of a genuinely injectable endpoint).
func parseSleep(s string) int {
	n := 0
	for _, seg := range []string{"SLEEP(", "pg_sleep(", "WAITFOR DELAY '0:0:"} {
		up := strings.ToUpper(s)
		if i := strings.Index(up, seg); i >= 0 {
			rest := s[i+len(seg):]
			for _, c := range rest {
				if c < '0' || c > '9' {
					break
				}
				n = n*10 + int(c-'0')
			}
			if n > 0 {
				return n
			}
		}
	}
	return n
}

func TestInjectionSkipsStaticAssets(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".js") {
			// a static chunk CANNOT delay: prove no time probe hits it by
			// never answering slowly here
			_, _ = w.Write([]byte("function f(){}"))
			return
		}
		_, _ = w.Write([]byte("<html><body><ul><li>Item 1</li></ul></body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/_next/static/chunks/app-abc.js", "constructor") // mined-from-bundle param
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	// no finding may reference the static chunk
	for _, f := range rec.all() {
		if strings.Contains(f.Asset, ".js") {
			t.Errorf("static asset was fuzzed: %s (%s)", f.Asset, f.Title)
		}
	}
}

func TestInjectionCleanApp(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Body("<html><body><ul><li>Item 1</li></ul></body></html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	seedParam(mc, ts.URL+"/items", "id")
	if err := (Injection{SleepSeconds: 1}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("clean app must produce no findings, got %d", len(got))
	}
}
