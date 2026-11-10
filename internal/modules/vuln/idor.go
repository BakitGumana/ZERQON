package vuln

import (
	"context"
	"fmt"
	"regexp"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// IDOR probes sequential identifiers: an object that resolves for a
// different, unauthenticated value suggests broken access control.
// Reported as "suspected" unless reproducibly different.
type IDOR struct{}

func (IDOR) Name() string       { return "idor" }
func (IDOR) MinMode() core.Mode { return core.ModeActive }

var idParamRe = regexp.MustCompile(`(?i)^(id|user_id|userid|uid|account|account_id|order_id|invoice_id|profile|doc_id|file_id)$`)

var idValues = []string{"1", "2", "1001", "1002"}

func (IDOR) Run(ctx context.Context, mc *core.ModuleContext) error {
	var targets []struct{ u, name string }
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			if idParamRe.MatchString(n) {
				targets = append(targets, struct{ u, name string }{u, n})
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range targets {
		p := p
		g.Go(func() error { return idorProbe(gctx, mc, p.u, p.name) })
	}
	return g.Wait()
}

func idorProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	var respA, respB *core.Probe
	for _, v := range idValues[:2] {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := mc.FetchScoped(ctx, setParam(u, name, v))
		if err != nil {
			return nil
		}
		if v == "1" {
			respA = resp
		} else {
			respB = resp
		}
	}
	if respA == nil || respB == nil {
		return nil
	}
	// Different objects for different ids, both accessible, content differs.
	if respA.Status != 200 || respB.Status != 200 {
		return nil
	}
	diff := 1 - detection.Similarity(detection.Normalize(respA.Body), detection.Normalize(respB.Body))
	if diff < 0.2 {
		return nil
	}
	probeURL := setParam(u, name, "2")
	if err := mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("Possible IDOR — %s accepts arbitrary identifiers", name),
		Severity: core.SevHigh,
		Asset:    u, URL: probeURL, Kind: "idor:" + name,
		Description: fmt.Sprintf("Changing %s=1 to %s=2 returns different object content without authorization differences. Manual verification needed to confirm the data belongs to another user.", name, name),
		Remediation: "Enforce object-level authorization: check the requester owns the object before returning it.",
		Prior:       0.55,
		Baseline:    respA, Payload: respB,
		Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
	}); err != nil {
		return err
	}
	return nil
}
