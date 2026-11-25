package vuln

import (
	"context"
	"fmt"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// NoSQLInjection (v4 E1, register H-91/H-77-class gap): NoSQL operator
// injection - the $ne/$gt/$where operator family on JSON and form surfaces.
// The oracle is boolean-blind by shape: an operator payload that changes the
// truth value of a login/query filter produces a DIFFERENT response class
// than the benign submit (paired truthy/falsy probes, evaluated through the
// standard verification pipeline).
type NoSQLInjection struct {
	MaxParams int // cap on param/endpoint combinations (default 40)
}

func (NoSQLInjection) Name() string       { return "nosql" }
func (NoSQLInjection) MinMode() core.Mode { return core.ModeActive }

// nosqlOperatorPairs are the paired truthy/falsy operator mutations: a real
// filter bypass flips the response between the two states; noise does not.
var nosqlOperatorPairs = []struct{ truthy, falsy string }{
	{`{"$ne":""}`, `{"$ne":"zzz-no-such-value-zq"}`},
	{`{"$gt":""}`, `{"$gt":"zzz-no-such-value-zq"}`},
	{`{"$regex":".*"}`, `{"$regex":"^zzz-no-such-value-zq$"}`},
}

func (NoSQLInjection) Run(ctx context.Context, mc *core.ModuleContext) error {
	if !mc.Settings.AuthEnabled || mc.Shared == nil || mc.Shared.Brain() == nil || !mc.Shared.Brain().Auth.LoggedIn {
		brain.Reason(mc, "suppressed", "nosql: operator injection needs an authenticated session (login filters are the target) - skipping honestly")
		return nil
	}
	maxParams := 40 // cap on param/endpoint combinations (mirrors injection)
	count := 0
	for u, names := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) {
			continue
		}
		for _, name := range names {
			if count >= maxParams {
				return nil
			}
			if !mc.CanRequest(ctx) {
				return nil
			}
			count++
			if err := nosqlProbe(ctx, mc, u, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func nosqlProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	// paired probes through the differential primitive: truthy mutation
	// (filter bypassed - matches everything) vs falsy (matches nothing).
	// A hit requires the PAIR to differ: truthy looks like the benign
	// response (access granted) while falsy diverges (filter applied).
	send := func(sctx context.Context, req *core.SurfaceRequest) (*core.Probe, error) {
		if req.JSONBody != "" {
			return mc.Client.Do(sctx, "POST", req.URL, []byte(req.JSONBody),
				map[string]string{"Content-Type": "application/json"})
		}
		return mc.FetchScopedForm(sctx, req.URL, parseFormValues(req.FormBody))
	}
	base := &core.SurfaceRequest{Method: "POST", URL: u, JSONBody: `{"` + name + `":"test-rmw"}`}

	var truthyResult, falsyResult *detection.DifferentialResult
	var baseline *core.Probe
	for _, pair := range nosqlOperatorPairs {
		probe := &detection.DifferentialProbe{
			Base: base,
			Send: send,
			RefetchBase: func(rctx context.Context) (*core.Probe, error) {
				return send(rctx, base)
			},
			Mutations: []core.Mutation{
				{Surface: core.SurfaceJSONBody, Key: name, Value: pair.truthy},
				{Surface: core.SurfaceJSONBody, Key: name, Value: pair.falsy},
			},
			Oracle: detection.OracleStatus,
			Reasoning: []string{
				"hypothesis: " + u + " binds " + name + " into a NoSQL filter without operator sanitization",
			},
		}
		results, b, err := probe.Run(ctx)
		if err != nil {
			return nil
		}
		baseline = b
		if len(results) < 2 {
			continue
		}
		truthy, falsy := results[0], results[1]
		if truthy.Skipped != "" || falsy.Skipped != "" || truthy.Payload == nil || falsy.Payload == nil {
			continue
		}
		// the bypass signature (either direction): the PAIR diverges - one
		// probe behaves like the benign response (access as usual) while the
		// other flips (filter bypassed or denied). A value-shaped filter
		// treats both operator objects identically; operators do not.
		sameAsBenign := func(p *core.Probe) bool { return p.Status/100 == baseline.Status/100 }
		if sameAsBenign(truthy.Payload) != sameAsBenign(falsy.Payload) {
			// the BYPASS probe is the diverging one (its status differs from
			// the benign control - that is the filter flipping); it becomes
			// the candidate payload, benign stays the baseline
			if sameAsBenign(truthy.Payload) {
				truthyResult, falsyResult = &falsy, &truthy
			} else {
				truthyResult, falsyResult = &truthy, &falsy
			}
			break
		}
	}
	if truthyResult == nil || falsyResult == nil {
		return nil
	}

	brain.Reason(mc, "conclusion", fmt.Sprintf("nosql: %s %q - operator injection confirmed (pair diverged: %d vs %d, benign %d)",
		u, name, truthyResult.Payload.Status, falsyResult.Payload.Status, baseline.Status))
	// CandidateFor attaches truthyResult.Payload as the probe evidence - pass
	// the BYPASS probe as truthyResult so the candidate shows the flip
	cand := (&detection.DifferentialProbe{
		Base: base, Send: send, Oracle: detection.OracleBlind,
	}).CandidateFor(*truthyResult, baseline,
		fmt.Sprintf("NoSQL operator injection - %s accepts %s operators", u, name),
		core.SevCritical,
		fmt.Sprintf("The %s parameter is bound into a NoSQL filter without operator sanitization: the paired operator probes FLIPPED the response (%d vs %d, benign %d). An operator object in place of a value bypasses the filter - for login filters that is authentication bypass; for data filters, full-collection read.",
			name, truthyResult.Payload.Status, falsyResult.Payload.Status, baseline.Status),
		"Strip operator keys ($-prefixed) from user input or bind values strictly by type; reject objects where a scalar is expected.")
	cand.Kind = "nosql-operator:" + name // stable legacy-style kind
	cand.Prior = 0.85
	cand.Resend = func(rctx context.Context) (*core.Probe, error) {
		return send(rctx, core.Inject(base, core.Mutation{Surface: core.SurfaceJSONBody, Key: name, Value: truthyResult.Mutation.Value}))
	}
	cand.Reasoning = append(cand.Reasoning,
		fmt.Sprintf("observation: paired operator probes diverged (%d vs %d, benign %d)", truthyResult.Payload.Status, falsyResult.Payload.Status, baseline.Status),
		"conclusion: operator injection - the filter treats operator objects as operators, not values")
	return mc.AddFinding(ctx, cand)
}
