package vuln

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// Pollution probes for prototype pollution: parameters that get merged
// into server/client objects via __proto__ or constructor.prototype.
// Vulnerability signal (deterministic, low false positive): the polluted
// request produces a structural failure or an echo the control request
// does not — merge behavior the control cannot produce. Reported as
// suspected: confirmation usually needs code review or browser execution.
type Pollution struct{}

func (Pollution) Name() string       { return "pollution" }
func (Pollution) MinMode() core.Mode { return core.ModeActive }

var protoErrorRe = regexp.MustCompile(`(?i)(proto|prototype|cannot (?:convert|set|read).{0,40}property|hasOwnProperty|call stack size)`)

// pollutionShapes are the merge-syntax variants.
var pollutionShapes = []string{
	"__proto__[rmwpollute]=rmwpollute",
	"__proto__.rmwpollute=rmwpollute",
	"constructor[prototype][rmwpollute]=rmwpollute",
}

func (Pollution) Run(ctx context.Context, mc *core.ModuleContext) error {
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			if mc.Shared.Brain() != nil && mc.Shared.Brain().RoleFor(u, n) == core.RoleToken {
				continue
			}
			if err := pollutionProbe(ctx, mc, u, n); err != nil {
				return err
			}
		}
	}
	return nil
}

func pollutionProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	brain.Reason(mc, "hypothesis", fmt.Sprintf("pollution: %s %q — probing __proto__/constructor merge shapes against a control request", u, name))

	control, err := mc.FetchScoped(ctx, setParamAlways(u, name, "rmwcontrol"))
	if err != nil {
		return nil
	}
	if w := detection.DetectWAF(control); w != nil && w.Blocked {
		return nil
	}

	for _, shape := range pollutionShapes {
		if !mc.CanRequest(ctx) {
			return nil
		}
		// the pollution SHAPE is the parameter value: ?param=__proto__[k]=v
		probeURL := setParamAlways(u, name, shape)
		resp, err := mc.FetchScoped(ctx, probeURL)
		if err != nil {
			continue
		}
		noteWAF(mc, resp)

		signal := ""
		low := strings.ToLower(resp.Body)
		// the echo signal requires JSON-STRUCTURAL position: plain HTML
		// reflection of the payload is just reflection, not merge behavior
		ct := resp.Headers.Get("Content-Type")
		structuralEcho := strings.Contains(low, "\"rmwpollute\"") && (strings.Contains(ct, "json") || strings.Contains(low, "{") && strings.Contains(low, "}"))
		if resp.Status >= 500 && protoErrorRe.MatchString(low) && control.Status < 500 {
			signal = fmt.Sprintf("server failed with a prototype-related error (%d) the control request does not produce", resp.Status)
		} else if structuralEcho && !strings.Contains(control.Body, "rmwpollute") {
			signal = "the polluted key appears inside a JSON structure the control request does not produce — the merge accepts __proto__/constructor input"
		}
		if signal == "" {
			continue
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("pollution: %s %q — %s", u, name, signal))
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Possible prototype pollution via %s", name),
			Severity: core.SevMedium,
			Asset:    u, URL: probeURL, Kind: "proto-pollution:" + name,
			Description: fmt.Sprintf("Submitting %s through %s produced merge behavior the control request does not: %s. Prototype pollution can escalate to XSS, authentication bypass or RCE depending on which gadgets the application exposes — manual confirmation recommended.", shape, name, signal),
			Remediation: "Use null-prototype objects (Object.create(null)) for merges, validate keys against __proto__/constructor/prototype, or freeze Object.prototype.",
			Prior:       0.6,
			Baseline:    control, Payload: resp,
			Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s %q is merged into an object without key filtering", name, u),
				fmt.Sprintf("observation: %s — control request is clean", signal),
				"conclusion: merge accepts prototype-shape keys — gadget-dependent impact, manual confirmation advised",
			},
		})
	}
	return nil
}
