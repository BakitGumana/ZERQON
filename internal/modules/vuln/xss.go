package vuln

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// XSS probes discovered parameters for reflected cross-site scripting.
// A finding requires the payload to appear raw (unescaped) in the response
// and to reproduce across re-sends.
type XSS struct{}

func (XSS) Name() string       { return "xss" }
func (XSS) MinMode() core.Mode { return core.ModeActive }

var xssPayloads = []struct {
	body string
	note string
}{
	{`<script>rmwx9y2</script>`, "script tag"},
	{`"><svg onload=rmwx9y2>`, "attribute breakout + svg"},
	{`'rmwx9y2<img src=x onerror=rmwx9y2>`, "img handler"},
}

func (XSS) Run(ctx context.Context, mc *core.ModuleContext) error {
	targets := xssTargets(mc)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range targets {
		p := p
		g.Go(func() error { return xssProbe(gctx, mc, p) })
	}
	return g.Wait()
}

type xssParam struct{ u, name string }

func xssTargets(mc *core.ModuleContext) []xssParam {
	var out []xssParam
	seen := map[string]bool{}
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			key := u + "|" + n
			if !seen[key] {
				seen[key] = true
				out = append(out, xssParam{u, n})
			}
		}
	}
	if len(out) == 0 {
		base, err := core.BaseURL(mc.Settings.Target)
		if err == nil {
			out = []xssParam{{base, "q"}, {base, "search"}}
		}
	}
	// high-signal params first; shrink further when the budget is tight
	if left := mc.BudgetLeft(); left > 0 && left < int64(150) {
		if len(out) > 20 {
			out = out[:20]
		}
	}
	if len(out) > 40 {
		out = out[:40]
	}
	sort.Slice(out, func(i, j int) bool {
		pi, pj := core.ParamPriority(out[i].name), core.ParamPriority(out[j].name)
		if pi != pj {
			return pi < pj
		}
		if out[i].u != out[j].u {
			return out[i].u < out[j].u
		}
		return out[i].name < out[j].name
	})
	return out
}

func xssProbe(ctx context.Context, mc *core.ModuleContext, p xssParam) error {
	baseline, err := mc.Baseline(p.u+"|"+p.name+"|xss", func() (*core.Probe, error) {
		return mc.FetchScoped(ctx, p.u)
	})
	if err != nil {
		return nil
	}
	for _, pl := range xssPayloads {
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := setParamX(mc.NextPathVariant(p.u), p.name, mc.EncodePayload(pl.body))
		resp, err := mc.FetchScoped(ctx, probeURL)
		if err != nil {
			return nil
		}
		noteWAF(mc, resp)
		if !strings.Contains(resp.Body, pl.body) {
			continue // encoded or stripped
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Reflected XSS (%s) — %s", pl.note, p.name),
			Severity: core.SevHigh,
			Asset:    p.u, URL: probeURL, Kind: "xss-reflected:" + p.name,
			Description: fmt.Sprintf("The %s payload is reflected unescaped in the response, so a crafted link can execute script in a victim's browser.", pl.note),
			Remediation: "HTML-escape user input on output and use contextual auto-escaping templates.",
			Prior:       0.85,
			Baseline:    baseline, Payload: resp,
			Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
		}); err != nil {
			return err
		}
	}
	return nil
}

func setParamX(rawURL, name, value string) string {
	return setParam(rawURL, name, value)
}
