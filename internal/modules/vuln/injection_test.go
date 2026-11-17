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
	// 2s server delay vs the module's 1s-payload threshold (median + 80%
	// of 1s): a wide margin so parallel -race load on the baseline samples
	// cannot flip the verdict (this was flaky at 1.2s under full-suite load)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "SLEEP") || strings.Contains(id, "pg_sleep") || strings.Contains(id, "WAITFOR") {
			time.Sleep(2000 * time.Millisecond)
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
		t.Errorf("module confirmed delay twice: verdict=%s", got[0].Verdict)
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
