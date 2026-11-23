package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
)

// assetCollector records assets added during a test (mutex-guarded:
// concurrent crawl workers append to it).
type assetCollector struct {
	mu    sync.Mutex
	items []core.Asset
}

func (a *assetCollector) AddAsset(ctx context.Context, mc *core.ModuleContext, asset core.Asset) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.items = append(a.items, asset)
	return nil
}

func (a *assetCollector) has(assetType, value string) bool {
	for _, it := range a.items {
		if it.AssetType == assetType && it.Value == value {
			return true
		}
	}
	return false
}

func (a *assetCollector) count(assetType string) int {
	n := 0
	for _, it := range a.items {
		if it.AssetType == assetType {
			n++
		}
	}
	return n
}

// testHarness builds a ModuleContext against a test server.
func testHarness(t *testing.T, tsURL string) (*core.ModuleContext, *assetCollector) {
	t.Helper()
	settings := core.DefaultSettings()
	settings.Target = tsURL
	settings.Mode = core.ModeSafe
	settings.Concurrency = 8
	settings.MaxPages = 20
	settings.Rate = 1000
	// enforced scope: keeps the modules' scope-filter paths (wayback H-3
	// etc.) exercised even though scans default to unenforced
	scope, err := core.NewScope(tsURL, false, true)
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.New(&settings)
	if err != nil {
		t.Fatal(err)
	}
	assets := &assetCollector{}
	mc := core.NewModuleContext("test", &settings, scope, &core.EventBus{}, core.NewScanShared(), client, nil, assets)
	return mc, assets
}

func TestCrawl(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/about">About</a><a href="/blog?id=3">Blog</a>` +
				`<form><input name="q"><input name="ref"></form>`))
		case "/about":
			_, _ = w.Write([]byte(`<a href="/">Home</a>`))
		case "/blog":
			_, _ = w.Write([]byte(`blog page`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer ts.Close()

	mc, assets := testHarness(t, ts.URL)
	if err := (Crawl{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if !assets.has("url", ts.URL+"/about") {
		t.Errorf("about page not crawled: %+v", assets.items)
	}
	if !assets.has("url", ts.URL+"/blog?id=3") {
		t.Errorf("blog page with query not crawled")
	}
	params := mc.Shared.Params()
	if len(params[ts.URL]) < 2 || !contains(params[ts.URL], "q") {
		t.Errorf("form params not captured: %v", params)
	}
	// params key on the PATH: /blog?id=3 and /blog?id=4 are one endpoint
	if !contains(params[ts.URL+"/blog"], "id") {
		t.Errorf("query param not captured: %v", params)
	}
}

func TestTech(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4"></head>` +
			`<body><div class="wp-content">hi<script src="/js/jquery-3.6.0.min.js"></script></div></body></html>`))
	}))
	defer ts.Close()

	mc, assets := testHarness(t, ts.URL)
	if err := (Tech{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WordPress", "nginx", "jQuery"} {
		found := false
		for _, a := range assets.items {
			if a.AssetType == "tech" && a.Value == want {
				found = true
			}
		}
		if !found {
			t.Errorf("tech %q not detected: %+v", want, assets.items)
		}
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
