package vuln

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// Playbook probes the product-specific checks the brain derived from the
// detected stack: a human who sees "WordPress" immediately checks wp-json
// user enumeration and xmlrpc; the playbook gives the scanner that instinct.
// Same discipline as exposed_files: every candidate carries a soft-404
// baseline, and evidence substrings must actually appear.
type Playbook struct{}

func (Playbook) Name() string       { return "playbook" }
func (Playbook) MinMode() core.Mode { return core.ModeSafe }

func (Playbook) Run(ctx context.Context, mc *core.ModuleContext) error {
	b := mc.Shared.Brain()
	if b == nil || len(b.Checks) == 0 {
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("playbook: %d product-specific checks derived from the detected stack", len(b.Checks)))
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}

	// one soft-404 baseline for the whole run
	baseline, err := mc.FetchScoped(ctx, base+"/rmw-probe-"+randToken()+".sql")
	if err != nil {
		return nil
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, c := range b.Checks {
		c := c
		g.Go(func() error {
			if !mc.CanRequest(gctx) {
				return nil
			}
			resp, err := mc.FetchScoped(gctx, base+c.Path)
			if err != nil {
				return nil
			}
			if resp.Status != 200 {
				return nil
			}
			// evidence substrings must actually appear (soft-404 pages that
			// echo nothing distinctive are already killed by the baseline)
			hit := ""
			for _, ev := range c.Evidence {
				if strings.Contains(strings.ToLower(resp.Body), strings.ToLower(ev)) {
					hit = ev
					break
				}
			}
			if hit == "" {
				brain.Reason(mc, "suppressed", fmt.Sprintf("playbook: %s answered %d but no playbook evidence (%s) in the body — not the real thing", c.Path, resp.Status, strings.Join(c.Evidence, "|")))
				return nil
			}
			brain.Reason(mc, "conclusion", fmt.Sprintf("playbook: %s exposed — evidence %q — %s", c.Path, hit, c.Why))
			return mc.AddFinding(gctx, &core.Candidate{
				Title:       c.Title,
				Severity:    c.Severity,
				Asset:       c.Path,
				URL:         base + c.Path,
				Kind:        "playbook:" + strings.TrimPrefix(c.Path, "/"),
				Description: fmt.Sprintf("%s Detected because the stack fingerprint (%s) flagged this check: %s.", c.Why, techNames(b), c.Why),
				Remediation: "Restrict or remove this endpoint in production.",
				Prior:       0.8,
				Baseline:    baseline, Payload: resp,
				Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, base+c.Path) },
				Reasoning: []string{
					fmt.Sprintf("hypothesis: stack fingerprint suggests %s exists at %s", c.Title, c.Path),
					fmt.Sprintf("observation: endpoint answered %d with playbook evidence %q", resp.Status, hit),
					"conclusion: " + c.Why,
				},
			})
		})
	}
	return g.Wait()
}

func techNames(b *core.TargetModel) string {
	names := make([]string, 0, len(b.Tech))
	for _, te := range b.Tech {
		names = append(names, te.Name)
	}
	if len(names) == 0 {
		return "unknown stack"
	}
	return strings.Join(names, ", ")
}

var _ = detection.Similarity // keep import parity with sibling modules
