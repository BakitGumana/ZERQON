package recon

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Crawl is a bounded BFS crawler over the target host. It records pages as
// assets and feeds discovered URLs/params into ScanShared for later modules.
type Crawl struct{}

func (Crawl) Name() string       { return "crawl" }
func (Crawl) MinMode() core.Mode { return core.ModePassive }

func (Crawl) Phase() int { return 0 }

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

	// All crawl state is guarded: batch workers run concurrently and touch
	// visited/queue/pages. The mutex keeps the BFS state race-free; the
	// atomic counter lets workers respect the page budget lock-free.
	var mu sync.Mutex
	visited := map[string]bool{seed: true}
	queue := []string{seed}
	var pages atomic.Int64

	for len(queue) > 0 && int(pages.Load()) < mc.Settings.MaxPages && ctx.Err() == nil {
		batch := queue
		queue = nil
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(mc.Settings.Concurrency)
		for _, u := range batch {
			u := u
			if int(pages.Load())+len(batch) > mc.Settings.MaxPages {
				break
			}
			g.Go(func() error {
				// FetchScoped, not Client.Get: on a bot-mitigated host every
				// page must render through the wired browser (the gateway
				// owns scope, budget and the challenge fallback — bypassing
				// it is how the crawl once mapped Vercel's ecosystem instead
				// of the app behind the wall)
				resp, err := mc.FetchScoped(gctx, u)
				if err != nil {
					return nil
				}
				pages.Add(1)
				_ = mc.AddAsset(gctx, core.Asset{Value: u, AssetType: "url"})
				mc.Shared.AddPage(u)
				for link, params := range extractLinks(u, resp.Body, mc) {
					if len(params) > 0 {
						// params key on the PATH (query stripped): /items?id=7
						// and /items?id=9 are the same endpoint — keying on
						// the full URL produced duplicate probe targets
						if lp, err := url.Parse(link); err == nil {
							pathOnly := lp.Scheme + "://" + lp.Host + lp.Path
							mc.Shared.AddParams(pathOnly, params...)
							// harvest observed param VALUES: the brain classifies
							// by shape (id=42 vs token=<hex>), which feeds every
							// attack module's targeting
							q := lp.Query()
							for _, name := range params {
								if vs := q[name]; len(vs) > 0 && vs[0] != "" {
									mc.Shared.AddParamSample(pathOnly, name, vs[0])
								}
							}
						}
					}
					mu.Lock()
					if !mc.Scope.InScope(link) || visited[link] {
						mu.Unlock()
						continue
					}
					visited[link] = true
					queue = append(queue, link)
					mu.Unlock()
				}
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return err
		}
	}
	mc.Logf("crawled %d pages", int(pages.Load()))
	return nil
}

func normalizeBase(target string) (string, error) {
	h, err := core.NormalizeHost(target)
	if err != nil {
		return "", err
	}
	return "https://" + h, nil
}

// extractLinks pulls same-site anchors and form params/forms from HTML.
func extractLinks(base, body string, mc *core.ModuleContext) map[string][]string {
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

	// <script src="..."> → in-scope JS files for js_analysis; OFF-scope
	// scripts are the ecosystem inventory (Session 3h): third-party code
	// the target loads — supply-chain visibility, zero extra requests
	for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		b, _ := url.Parse(base)
		abs := b.ResolveReference(u)
		abs.Fragment = ""
		if mc.Scope.InScope(abs.String()) {
			mc.Shared.AddJS(abs.String())
			continue
		}
		if mc.Shared.Brain() != nil {
			mc.Shared.Brain().AddIntel(core.IntelEntry{
				Kind:  "third-party",
				Value: abs.String(),
				File:  base,
				Feeds: []string{"ecosystem"},
			})
		}
		_ = mc.AddAsset(context.Background(), core.Asset{Value: abs.String(), AssetType: "script", Source: "crawl"})
	}

	// <input name="..."> inside GET forms → params for the current page;
	// POST forms go to Shared.Forms() for the form-probing modules.
	for _, f := range extractForms(base, body) {
		if f.method == "post" {
			if len(f.fields) > 0 {
				mc.Shared.AddForm(f.action, f.fields...)
			}
			continue
		}
		for _, name := range f.fields {
			out[base] = append(out[base], name)
		}
	}
	return out
}

// webForm is one parsed <form> block.
type webForm struct {
	action string
	method string // "get" | "post"
	fields []string
}

var (
	formRe    = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	formTagRe = regexp.MustCompile(`(?is)<form\b([^>]*)>`)
	actionRe  = regexp.MustCompile(`(?i)action\s*=\s*["']?([^"'>\s]+)`)
	methodRe  = regexp.MustCompile(`(?i)method\s*=\s*["']?(\w+)`)
)

// extractForms parses <form> blocks into resolved actions, methods and
// field names.
func extractForms(base, body string) []webForm {
	var out []webForm
	for _, block := range formRe.FindAllString(body, -1) {
		tag := formTagRe.FindStringSubmatch(block)
		if tag == nil {
			continue
		}
		f := webForm{action: base, method: "get"}
		if m := actionRe.FindStringSubmatch(tag[1]); m != nil && strings.TrimSpace(m[1]) != "" {
			u, err := url.Parse(strings.TrimSpace(m[1]))
			if err != nil {
				continue
			}
			b, _ := url.Parse(base)
			resolved := b.ResolveReference(u)
			resolved.Fragment = ""
			f.action = resolved.String()
		}
		if m := methodRe.FindStringSubmatch(tag[1]); m != nil {
			f.method = strings.ToLower(m[1])
		}
		seen := map[string]bool{}
		for _, m := range inputNameRe.FindAllStringSubmatch(block, -1) {
			name := strings.TrimSpace(m[1])
			if name != "" && !seen[name] {
				seen[name] = true
				f.fields = append(f.fields, name)
			}
		}
		out = append(out, f)
	}
	return out
}
