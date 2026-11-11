package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
	"github.com/IloveSinigang666/roastmywebsite/internal/httpclient"
)

type recorder struct {
	mu    sync.Mutex
	items []*core.Finding
}

func (r *recorder) sink() *detection.Sink {
	return &detection.Sink{VerifyRounds: 2, OnFinding: func(f *core.Finding) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.items = append(r.items, f)
	}}
}

func (r *recorder) all() []*core.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*core.Finding{}, r.items...)
}

func vulnHarness(t *testing.T, tsURL string) (*core.ModuleContext, *recorder) {
	t.Helper()
	settings := core.DefaultSettings()
	settings.Target = tsURL
	return vulnHarnessWithSettings(t, &settings)
}

func vulnHarnessWithSettings(t *testing.T, settings *core.ScanSettings) (*core.ModuleContext, *recorder) {
	t.Helper()
	return vulnHarnessWithOOB(t, settings, nil)
}

func vulnHarnessWithOOB(t *testing.T, settings *core.ScanSettings, oob core.OOBRecorder) (*core.ModuleContext, *recorder) {
	t.Helper()
	settings.Concurrency = 8
	settings.Rate = 1000
	scope, err := core.NewScope(settings.Target, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.New(settings)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	shared := core.NewScanShared()
	shared.OOB = oob
	mc := core.NewModuleContext("test", settings, scope, &core.EventBus{}, shared, client, rec.sink(), nil)
	return mc, rec
}

// FPTestServer serves a custom 404 for unknown paths, real secrets for
// /.env and /.git/config, and a fake 200 "soft-404 body" for /database.sql.
func FPTestServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			_, _ = w.Write([]byte("APP_KEY=base64:AbCdEf123456\nDB_PASSWORD=s3cret\n"))
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
		case "/database.sql":
			// Server returns 200 but with the custom-404 body (common FP shape).
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><body><h1>Oops!</h1><p>Custom 404 - page not found on this site</p></body></html>"))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte("<html><body><h1>Oops!</h1><p>Custom 404 - page not found on this site</p></body></html>"))
		}
	}))
}

func TestExposedFilesRealAndSuppressed(t *testing.T) {
	ts := FPTestServer()
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (ExposedFiles{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()

	var env, git, db *core.Finding
	for _, f := range got {
		switch f.Asset {
		case "/.env":
			env = f
		case "/.git/config":
			git = f
		case "/database.sql":
			db = f
		}
	}
	if env == nil {
		t.Fatalf("expected /.env finding, got %+v", got)
	}
	if env.Verdict != core.VerdictVulnerable || env.Severity != core.SevCritical {
		t.Errorf("/.env: %s %s", env.Verdict, env.Severity)
	}
	if env.Confidence < 0.85 {
		t.Errorf("/.env confidence %.2f too low", env.Confidence)
	}
	if git == nil || git.Verdict != core.VerdictVulnerable {
		t.Errorf("/.git/config missing or wrong: %+v", git)
	}
	// The 200-with-404-body case must NOT become a vulnerable finding.
	if db != nil && db.Verdict == core.VerdictVulnerable {
		t.Errorf("/database.sql fake-200 must be suppressed, got verdict=%s conf=%.2f", db.Verdict, db.Confidence)
	}
	// And no finding at all for the 404 paths.
	for _, f := range got {
		if f.Asset == "/backup.zip" {
			t.Errorf("/backup.zip (404) should never be reported")
		}
	}
}

func TestExposedFilesScopeEnforced(t *testing.T) {
	ts := FPTestServer()
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	// Shrink scope to a different host: module must do nothing.
	mc.Scope, _ = core.NewScope("https://other.example", false)
	if err := (ExposedFiles{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("out-of-scope fetches must not produce findings, got %d", len(got))
	}
}
