package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// findingRecorder collects findings produced by the detection pipeline.
type findingRecorder struct {
	mu    sync.Mutex
	items []*core.Finding
}

func (r *findingRecorder) sink() *detection.Sink {
	return &detection.Sink{VerifyRounds: 2, OnFinding: func(f *core.Finding) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.items = append(r.items, f)
	}}
}

func (r *findingRecorder) all() []*core.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*core.Finding{}, r.items...)
}

func TestSecretsDetectsAWSKey(t *testing.T) {
	page := `<html><body><script>const config={key:"AKIAIOSFODNN7EXAMPLE",region:"eu-west-1"};</script></body></html>`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer ts.Close()

	mc, _ := testHarness(t, ts.URL)
	rec := &findingRecorder{}
	mc.Finder = rec.sink()

	if err := (Secrets{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].Severity != core.SevCritical || got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("bad finding: %s %s", got[0].Severity, got[0].Verdict)
	}
}

func TestSecretsCleanPage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><p>Nothing secret here.</p></body></html>`))
	}))
	defer ts.Close()

	mc, _ := testHarness(t, ts.URL)
	rec := &findingRecorder{}
	mc.Finder = rec.sink()

	if err := (Secrets{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("clean page must produce no findings, got %d", len(got))
	}
}
