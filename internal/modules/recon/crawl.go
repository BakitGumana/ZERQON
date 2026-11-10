package recon

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Crawl is a bounded BFS crawler over the target host. It records pages as
// assets and feeds discovered URLs/params into ScanShared for later modules.
type Crawl struct{}

func (Crawl) Name() string       { return "crawl" }
func (Crawl) MinMode() core.Mode { return core.ModePassive }

func (Crawl) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	seed := base
	probe, err := mc.FetchScoped(ctx, seed)
	if err != nil {
		return fmt.Errorf("fetch seed: %w", err)
	}
	_ = probe

	visited := map[string]bool{seed: true}
	queue := []string{seed}
	pages := 0

	for len(queue) > 0 && pages < mc.Settings.MaxPages && ctx.Err() == nil {
		batch := queue
		queue = nil
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(mc.Settings.Concurrency)
		for _, u := range batch {
			u := u
			if pages+len(batch) > mc.Settings.MaxPages {
				break
			}
			g.Go(func() error {
				if !mc.CanRequest(gctx) || !mc.Scope.InScope(u) {
					return nil
				}
				resp, err := mc.Client.Get(gctx, u, nil)
				if err != nil {
					return nil
				}
				pages++
				_ = mc.AddAsset(gctx, core.Asset{Value: u, AssetType: "url"})
				mc.Shared.AddPage(u)
				for link, params := range extractLinks(u, resp.Body) {
					if len(params) > 0 {
						mc.Shared.AddParams(link, params...)
					}
					if !mc.Scope.InScope(link) || visited[link] {
						continue
					}
					visited[link] = true
					queue = append(queue, link)
				}
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return err
		}
	}
	mc.Logf("crawled %d pages", pages)
	return nil
}

func normalizeBase(target string) (string, error) {
	h, err := core.NormalizeHost(target)
	if err != nil {
		return "", err
	}
	return "https://" + h, nil
}

// extractLinks pulls same-site anchors and form param names from HTML.
func extractLinks(base, body string) map[string][]string {
	out := map[string][]string{}
	lower := strings.ToLower(body)

	// <a href="...">
	for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" || strings.HasPrefix(raw, "#") ||
			strings.HasPrefix(lower, "javascript:") && strings.HasPrefix(raw, "javascript:") {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		b, _ := url.Parse(base)
		abs := b.ResolveReference(u)
		abs.Fragment = ""
		var params []string
		for k := range abs.Query() {
			params = append(params, k)
		}
		out[abs.String()] = params
	}

	// <input name="..."> inside forms → params for the current page
	for _, m := range inputNameRe.FindAllStringSubmatch(body, -1) {
		name := strings.TrimSpace(m[1])
		if name != "" {
			out[base] = append(out[base], name)
		}
	}
	return out
}
