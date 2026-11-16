package vuln

import (
	"context"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// SSTI probes discovered parameters for server-side template injection
// using distinctive template-math canaries: a page that renders
// {{7*'7'}} as 7777777 evaluated a template engine — and template
// injection is frequently remote-code execution. Almost no scanner tests
// this per-parameter; the target model's filter profiles also tell the
// module which params survive templating delimiters at all.
type SSTI struct {
	MaxParams int
}

func (SSTI) Name() string       { return "ssti" }
func (SSTI) MinMode() core.Mode { return core.ModeActive }

func (SSTI) Run(ctx context.Context, mc *core.ModuleContext) error {
	type target struct{ u, name string }
	var targets []target
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			// token-like params are never templated user input
			if mc.Shared.Brain() != nil && mc.Shared.Brain().RoleFor(u, n) == core.RoleToken {
				continue
			}
			targets = append(targets, target{u, n})
		}
	}
	max := 20
	if left := mc.BudgetLeft(); left > 0 && left < int64(120) {
		max = 8 // budget-aware
	}
	if len(targets) > max {
		targets = targets[:max]
	}
	if len(targets) == 0 {
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("ssti: %d parameters queued for template-math canaries ({{7*'7'}}, ${7*'7'}, <%%= 7*'7' %%>, #{7*'7'})", len(targets)))

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range targets {
		p := p
		g.Go(func() error { return sstiProbe(gctx, mc, p.u, p.name) })
	}
	return g.Wait()
}

func sstiProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	baseline, err := mc.Baseline(u+"|"+name+"|ssti", func() (*core.Probe, error) {
		if !mc.CanRequest(ctx) {
			return nil, fmt.Errorf("budget")
		}
		return mc.FetchScoped(ctx, setParam(u, name, "1"))
	})
	if err != nil {
		return nil
	}
	for _, tp := range detection.TemplateProbes() {
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := setParam(u, name, tp.Tmpl)
		resp, err := mc.FetchScoped(ctx, probeURL)
		if err != nil {
			return nil
		}
		noteWAF(mc, resp)
		engine := detection.DetectTemplateMath(resp.Body, tp.Tmpl)
		if engine == "" {
			continue
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("ssti: %s %q — template canary %q EVALUATED to %q (%s): code executes inside the template engine", u, name, tp.Tmpl, tp.Result, engine))
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Server-side template injection (%s) — %s", engine, name),
			Severity: core.SevCritical,
			Asset:    u, URL: probeURL, Kind: "ssti:" + name,
			Description: fmt.Sprintf("The %s parameter is evaluated by a %s template engine: the math canary %q rendered as %q instead of reflecting literally. Template injection at this depth commonly escalates to remote code execution.", name, engine, tp.Tmpl, tp.Result),
			Remediation: "Never pass user input into template rendering; use data variables, not template strings.",
			Prior:       0.85,
			Baseline:    baseline, Payload: resp,
			Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s %q may be interpolated into a server-side template", name, u),
				fmt.Sprintf("observation: canary %q EVALUATED to %q — the raw template is absent from the response", tp.Tmpl, tp.Result),
				fmt.Sprintf("conclusion: %s template engine executes attacker-supplied expressions — escalation to RCE is the standard next step", engine),
			},
		})
	}
	return nil
}
