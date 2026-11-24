package detection

// DifferentialProbe (v4 B2, register H-11/H-25): ONE primitive for the
// "same request, one slot changed, compare responses" family. Modules keep
// their orchestration (target selection, chaining, role logic); the probe
// owns the parts that were hand-rolled N times:
//   - independent baseline re-derivation before trusting the module's
//   - single-mutation invariant enforcement (core.AssertSingleSurfaceDiff)
//   - oracle evaluation with typed oracle kinds
//   - Candidate construction with Resend wired for reproducibility
//
// Deliberately NOT forced onto modules whose shape is not single-mutation
// (cache_deception's second-fetch proof, idor's multi-id chaining): their
// existing paths are already verify-gated; a forced migration would delete
// logic, not deduplicate it.

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// OracleKind names HOW the mutation's effect is detected. Part of the
// finding's evidence trail ("why it's believed").
type OracleKind string

const (
	OracleReflection OracleKind = "reflection"    // marker appears in the response
	OracleStatus     OracleKind = "status-class"  // status class flips vs baseline
	OracleBlind      OracleKind = "boolean-blind" // body-class delta between two truthy/falsy states
	OracleOOB        OracleKind = "oob"           // out-of-band callback fires
)

// DifferentialProbe is one differential series: a benign request plus N
// single-surface mutations evaluated with one oracle.
type DifferentialProbe struct {
	// Base is the benign request (the control).
	Base *core.SurfaceRequest
	// Send executes a request through the module's client (scope-checked,
	// rate-limited). The probe never sends on its own.
	Send func(ctx context.Context, req *core.SurfaceRequest) (*core.Probe, error)
	// RefetchBase independently re-fetches the control (optional but
	// strongly recommended - v4 A3). When the re-fetch disagrees with the
	// first observation, the fresh one wins and findings are tagged.
	RefetchBase func(ctx context.Context) (*core.Probe, error)
	// Mutations: each touches exactly one surface (enforced).
	Mutations []core.Mutation
	// Oracle: how the effect is detected.
	Oracle OracleKind
	// Marker, for reflection oracles: the needle searched in normalized
	// response bodies.
	Marker string
	// Reasoning, appended to every candidate's case file (may be nil).
	Reasoning []string
}

// DifferentialResult is one mutation's outcome.
type DifferentialResult struct {
	Mutation  core.Mutation
	Payload   *core.Probe
	Hit       bool   // oracle fired
	Signal    string // human-readable why
	Skipped   string // non-empty when the mutation could not be evaluated
	Rederived bool   // baseline was replaced by the independent re-fetch
}

// Run executes the series. It never sends a request itself except through
// Send; violations of the single-mutation invariant are skipped and
// reported, never evaluated (a two-surface diff proves nothing).
func (p *DifferentialProbe) Run(ctx context.Context) ([]DifferentialResult, *core.Probe, error) {
	if p.Base == nil || p.Send == nil {
		return nil, nil, fmt.Errorf("differential: base and send are required")
	}
	baseResp, err := p.Send(ctx, p.Base)
	if err != nil {
		return nil, nil, fmt.Errorf("differential: baseline send: %w", err)
	}
	base := baseResp
	rederived := false
	if p.RefetchBase != nil {
		if fresh, ferr := p.RefetchBase(ctx); ferr == nil && fresh != nil {
			if fresh.Status != baseResp.Status ||
				Similarity(Normalize(baseResp.Body), Normalize(fresh.Body)) < 0.90 {
				base = fresh
				rederived = true
			}
		}
	}

	var out []DifferentialResult
	for _, m := range p.Mutations {
		r := DifferentialResult{Mutation: m}
		injected := core.Inject(p.Base, m)
		if verr := core.AssertSingleSurfaceDiff(p.Base, injected); verr != nil {
			r.Skipped = verr.Error() // invariant violation: result would be meaningless
			out = append(out, r)
			continue
		}
		if ctx.Err() != nil {
			r.Skipped = "context cancelled"
			out = append(out, r)
			continue
		}
		resp, serr := p.Send(ctx, injected)
		if serr != nil {
			r.Skipped = serr.Error()
			out = append(out, r)
			continue
		}
		r.Payload = resp
		r.Hit, r.Signal = evaluateOracle(p.Oracle, p.Marker, base, resp, m)
		r.Rederived = rederived
		out = append(out, r)
	}
	return out, base, nil
}

// evaluateOracle applies the typed oracle to one mutation's response.
func evaluateOracle(kind OracleKind, marker string, base, resp *core.Probe, m core.Mutation) (bool, string) {
	switch kind {
	case OracleReflection:
		if marker != "" && strings.Contains(Normalize(resp.Body), Normalize(marker)) &&
			!strings.Contains(Normalize(base.Body), Normalize(marker)) {
			return true, "marker reflected in the response (absent from baseline)"
		}
		return false, ""
	case OracleStatus:
		baseClass, respClass := base.Status/100, resp.Status/100
		if respClass != baseClass && resp.Status < 300 {
			return true, fmt.Sprintf("status class moved %dxx -> %dxx for %s=%s", baseClass, respClass, m.Key, m.Value)
		}
		return false, ""
	case OracleBlind:
		// boolean-blind: the caller supplies the paired truthy mutation as a
		// second DifferentialProbe; here a body-class delta vs baseline is
		// the signal (the pairing happens in the module's orchestration).
		return false, "boolean-blind oracles pair two probes; evaluated by the caller"
	case OracleOOB:
		// the OOB callback arrives out-of-band; the caller polls its listener
		// and marks the hit itself
		return false, "oob oracles are confirmed by the listener; evaluated by the caller"
	default:
		return false, "unknown oracle"
	}
}

// CandidateFor builds the verified-path Candidate for a hit. The module
// passes it to mc.AddFinding as usual - verification still runs, the probe
// just guarantees the proof material is well-formed. baseline is the
// control response the caller kept from Run (re-derived when applicable).
func (p *DifferentialProbe) CandidateFor(r DifferentialResult, baseline *core.Probe, title string, severity core.Severity, description, remediation string) *core.Candidate {
	injected := core.Inject(p.Base, r.Mutation)
	reasoning := append([]string{}, p.Reasoning...)
	reasoning = append(reasoning, fmt.Sprintf(
		"differential: single %s mutation (%s=%s), oracle %s, hit: %s",
		r.Mutation.Surface, r.Mutation.Key, r.Mutation.Value, p.Oracle, r.Signal))
	cand := &core.Candidate{
		Title:       title,
		Severity:    severity,
		Asset:       injected.URL,
		URL:         injected.URL,
		Kind:        r.Mutation.Surface.String() + "-differential:" + r.Mutation.Key,
		Description: description,
		Remediation: remediation,
		Baseline:    baseline,
		Payload:     r.Payload,
		Tags:        []string{"oracle:" + string(p.Oracle), "surface:" + r.Mutation.Surface.String()},
		Reasoning:   reasoning,
	}
	if r.Rederived {
		cand.Tags = append(cand.Tags, "baseline-rederived")
	}
	return cand
}
