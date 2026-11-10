package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/httpclient"
)

// recSink collects candidates (mirrors the vuln-package recorder pattern).
type jsSink struct {
	cands []*core.Candidate
}

func (s *jsSink) AddFinding(ctx context.Context, mc *core.ModuleContext, c *core.Candidate) error {
	s.cands = append(s.cands, c)
	return nil
}

func (s *jsSink) AddAsset(ctx context.Context, mc *core.ModuleContext, a core.Asset) error {
	return nil
}

func TestJSAnalysisFindsSecretsAndEndpoints(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".js") {
			_, _ = w.Write([]byte(
				"var cfg={key:\"AKIAIOSFODNN7EXAMPLE\",tok:\"ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD\"};" +
					"fetch(\"/api/v1/orders\");fetch(\"/api/v2/users\");"))
			return
		}
		_, _ = w.Write([]byte(`<html><body><script src="/static/app.js"></script></body></html>`))
	}))
	defer ts.Close()

	settings := core.DefaultSettings()
	settings.Target = ts.URL
	settings.Rate = 1000
	scope, err := core.NewScope(ts.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.New(&settings)
	if err != nil {
		t.Fatal(err)
	}
	sink := &jsSink{}
	mc := core.NewModuleContext("test", &settings, scope, &core.EventBus{}, core.NewScanShared(), client, sink, nil)

	// simulate the crawler having discovered the JS file
	mc.Shared.AddJS(ts.URL + "/static/app.js")

	if err := (JSAnalysis{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if len(sink.cands) == 0 {
		t.Fatal("expected secret findings from the JS file")
	}
	joined := ""
	for _, c := range sink.cands {
		joined += c.Title + " | "
	}
	if !jsContains(joined, "AWS access key") || !jsContains(joined, "GitHub") {
		t.Errorf("expected AWS + GitHub key findings, got: %s", joined)
	}
}

func jsContains(s, sub string) bool {
	return strings.Contains(s, sub)
}
