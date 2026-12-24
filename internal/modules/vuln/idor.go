package vuln

import (
	"context"
	"fmt"
	"regexp"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// IDOR reasons about object-level access control the way a human does:
//  1. pick parameters that IDENTIFY objects (brain semantic roles, not a
//     fixed name list - `categoryid`, `record`, `invoice_no` all qualify),
//  2. fetch several object ids and check "same template, different data"
//     (identical layout would be a soft-404 twin; completely different
//     pages are just different pages),
//  3. when authenticated testing is on, fetch the same id ANONYMOUSLY:
//     an object served identically without credentials is the strongest
//     possible confirmation; credentials-required drops the prior honestly.
type IDOR struct{}

func (IDOR) Name() string       { return "idor" }
func (IDOR) MinMode() core.Mode { return core.ModeActive }

var idParamRe = regexp.MustCompile(`(?i)^(id|user_id|userid|uid|account|account_id|order_id|invoice_id|profile|doc_id|file_id)$`)

var idValues = []string{"1", "2", "1001", "1002"}

func (IDOR) Run(ctx context.Context, mc *core.ModuleContext) error {
	type target struct {
		u, name, role string
	}
	var targets []target
	if b := mc.Shared.Brain(); b != nil {
		for _, ps := range b.Params {
			// classifier-selected object identifiers, plus numeric params
			// whose name still says identifier (double signal)
			if ps.Role == core.RoleObjectID || (ps.Role == core.RoleNumeric && idParamRe.MatchString(ps.Name)) {
				targets = append(targets, target{u: ps.URL, name: ps.Name, role: string(ps.Role)})
			}
		}
		brain.Reason(mc, "hypothesis", fmt.Sprintf("idor: brain selected %d object-id parameters from the semantic classifier", len(targets)))
	} else {
		// no brain (unit tests, passive-only): fall back to the name list
		for u, names := range mc.Shared.Params() {
			for _, n := range names {
				if idParamRe.MatchString(n) {
					targets = append(targets, target{u: u, name: n, role: "name-match"})
				}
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
		g.Go(func() error { return idorProbe(gctx, mc, p.u, p.name, p.role) })
	}
	return g.Wait()
}

func idorProbe(ctx context.Context, mc *core.ModuleContext, u, name, role string) error {
	// norm masks this target's measured churn before comparing
	norm := func(b string) string {
		var dyn []string
		if mc.Shared != nil && mc.Shared.Brain() != nil {
			dyn = mc.Shared.Brain().Noise.DynamicTokens
		}
		return detection.SemanticNormalize(b, dyn)
	}
	// chaining: probe values start from REAL ids the crawl observed (a link
	// carried id=42 → neighbors 41/43 are actual objects), falling back to
	// the generic list when nothing was harvested
	vals := idValues
	if sample, ok := mc.Shared.ParamSamples()[u+"|"+name]; ok && isNumeric(sample) {
		n := atoi(sample)
		vals = []string{itoa(n - 1), itoa(n + 1), sample}
		if n <= 1 {
			vals = []string{itoa(n + 1), sample, "2"}
		}
		brain.Reason(mc, "hypothesis", fmt.Sprintf("idor: %s %q - crawl observed %s=%s; probing neighboring real objects %v instead of blind guesses", u, name, name, sample, vals))
	} else {
		brain.Reason(mc, "hypothesis", fmt.Sprintf("idor: %s %q (role %s) - fetching object ids %v to compare object shapes", u, name, role, idValues))
	}

	var first, second *core.Probe
	var firstVal, secondVal string
	for _, v := range vals {
		if !mc.CanRequest(ctx) {
			break
		}
		resp, err := mc.FetchScoped(ctx, setParam(u, name, v))
		if err != nil {
			return nil
		}
		if resp.Status != 200 {
			brain.Reason(mc, "belief", fmt.Sprintf("idor: %s=%s answered %d - object not publicly listed, weaker hypothesis", name, v, resp.Status))
			continue
		}
		if first == nil {
			first = resp
			firstVal = v
		} else if second == nil {
			second = resp
			secondVal = v
			break
		}
	}
	if first == nil || second == nil {
		return nil
	}

	sim := detection.Similarity(norm(first.Body), norm(second.Body))
	// same template, different data: not identical (soft-404 twin) and not
	// a different page entirely
	if sim < 0.20 || sim > 0.97 {
		brain.Reason(mc, "suppressed", fmt.Sprintf("idor: %s %q - ids returned %s bodies (sim %.2f); identical would be soft-404 noise, unrelated pages prove nothing", name, name, simWord(sim), sim))
		return nil
	}
	probeURL := setParam(u, name, secondVal)

	prior := 0.55
	desc := fmt.Sprintf("Changing %s=1 to %s=2 returns a different object with the same page template, without any authorization difference. Manual verification needed to confirm the data belongs to another user.", name, name)

	// authenticated differential: when the scan rides a session, fetch the
	// same object anonymously - identical anonymous access is the strong
	// confirmation a human pentester looks for.
	authed := mc.Settings.AuthEnabled && mc.Shared != nil && mc.Shared.Brain() != nil && mc.Shared.Brain().Auth.LoggedIn
	if authed {
		if anon, err := mc.FetchScopedHeaders(ctx, probeURL, map[string]string{"Cookie": ""}); err == nil {
			switch {
			case anon.Status == 200 && detection.Similarity(norm(anon.Body), norm(second.Body)) > 0.9:
				prior = 0.85
				desc = fmt.Sprintf("Object %s=%s is served IDENTICALLY without credentials (authenticated and anonymous responses match, %d). Object-level authorization is missing, not just weak.", name, secondVal, anon.Status)
				brain.Reason(mc, "conclusion", fmt.Sprintf("idor: %s %q - CONFIRMED strong: object %s served to anonymous request too (200, sim > 0.9)", u, name, secondVal))
			case anon.Status == 401 || anon.Status == 403 || anon.Status == 302:
				prior = 0.5
				desc = fmt.Sprintf("Object %s=%s requires a session (anonymous answered %d), but different ids return different user data for the same session. Verify the ids belong to other users.", name, secondVal, anon.Status)
				brain.Reason(mc, "belief", fmt.Sprintf("idor: %s %q - anonymous answered %d; id-switching within a session still worth manual review, prior lowered", u, name, anon.Status))
			default:
				brain.Reason(mc, "belief", fmt.Sprintf("idor: %s %q - anonymous answered %d; keeping moderate prior", u, name, anon.Status))
			}
		}
	}

	return mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("Possible IDOR - %s accepts arbitrary identifiers", name),
		Severity: core.SevHigh,
		Asset:    u, URL: probeURL, Kind: "idor:" + name,
		Description: desc,
		Remediation: "Enforce object-level authorization: check the requester owns the object before returning it.",
		Prior:       prior,
		Baseline:    first, Payload: second,
		// v4 W1.2 (H-02): independent baseline re-fetch (re-fetch the first
		// observed object id through the same param)
		RefetchBaseline: func(rctx context.Context) (*core.Probe, error) {
			return mc.FetchScoped(rctx, setParam(u, name, firstVal))
		},
		Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
		Reasoning: []string{
			fmt.Sprintf("hypothesis: %s %q (role %s) identifies objects; probed %v", name, u, role, vals),
			fmt.Sprintf("observation: two distinct objects (ids) both answered 200 with same-template bodies (similarity %.2f)", sim),
		},
	})
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func simWord(sim float64) string {
	switch {
	case sim > 0.97:
		return "identical"
	case sim < 0.20:
		return "unrelated"
	default:
		return "related"
	}
}
