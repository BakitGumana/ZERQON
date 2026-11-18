package vuln

// AuthMatrix is the multi-role A/B test (Session 5): access to
// privileged-looking URLs is fetched as THREE identities and the
// differences are the verdicts:
//
//	role A (the configured session, the client's default cookie)
//	role B (an optional second session cookie, Settings.AuthCookieB)
//	anonymous (Cookie header deliberately empty)
//
// Deterministic verdicts from status + normalized body similarity:
//   - A=200, anonymous=200, same body   → the "authenticated" endpoint is
//     reachable with NO session at all (missing access control, high)
//   - A=200, B=200, same body on a privileged URL → the two configured
//     roles see identical content (no role separation — medium, honestly
//     phrased since only the operator knows what A and B are)
//   - A=200, B=403 → role separation WORKS on that URL (recorded as a
//     belief, never a finding)
//
// The client's cookie precedence makes this clean: passing no Cookie
// header uses the session; {"Cookie": ""} opts out (anonymous);
// {"Cookie": "...B..."} overrides (role B).

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// AuthMatrix probes the authorization matrix across configured roles.
type AuthMatrix struct {
	MaxURLs int
}

func (AuthMatrix) Name() string       { return "auth_matrix" }
func (AuthMatrix) MinMode() core.Mode { return core.ModeActive }

// privilegedPathRe ranks URLs the matrix should care about: pages that
// SHOULD differ per role. Everything else matching is noise.
var privilegedPathRe = regexp.MustCompile(`(?i)(admin|user|profile|settings|dashboard|account|manage|config|internal|member|panel|customer)`)

func (m AuthMatrix) Run(ctx context.Context, mc *core.ModuleContext) error {
	hasB := strings.TrimSpace(mc.Settings.AuthCookieB) != ""
	if !mc.Settings.AuthEnabled && !hasB {
		// no session at all: the matrix degenerates to anonymous-only
		// probing, which the auth/id modules already cover better
		brain.Reason(mc, "suppressed", "auth_matrix: no authenticated session configured — the A/B matrix needs at least one session cookie (role B optional)")
		return nil
	}
	urls := matrixTargets(mc, m.MaxURLs)
	if len(urls) == 0 {
		brain.Reason(mc, "suppressed", "auth_matrix: no privileged-looking URLs discovered by the crawl — nothing to diff")
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf(
		"auth_matrix: diffing %d privileged-looking URL(s) across identities (role A = configured session%s, anonymous)",
		len(urls), map[bool]string{true: " + role B = second cookie", false: ""}[hasB]))

	for _, u := range urls {
		if ctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		if !mc.Scope.InScope(u) {
			brain.Reason(mc, "suppressed", "auth_matrix: "+u+" is outside the authorized scope — skipped")
			continue
		}
		if err := matrixProbe(ctx, mc, u, hasB); err != nil {
			return err
		}
	}
	return nil
}

// matrixTargets picks privileged-looking URLs from the crawl results,
// ranked by how strongly the path signals a role boundary.
func matrixTargets(mc *core.ModuleContext, max int) []string {
	if max <= 0 {
		max = 12
	}
	seen := map[string]bool{}
	type ranked struct {
		u    string
		rank int
	}
	var out []ranked
	add := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || seen[u.String()] {
			return
		}
		seen[u.String()] = true
		path := strings.ToLower(u.Path)
		if !privilegedPathRe.MatchString(path) {
			return
		}
		rank := 0
		for _, w := range []string{"admin", "manage", "config", "internal", "panel", "user", "profile", "settings", "dashboard", "account", "member", "customer"} {
			if strings.Contains(path, w) {
				rank++
			}
		}
		out = append(out, ranked{u.String(), rank})
	}
	for u := range mc.Shared.Params() {
		add(u)
	}
	for _, p := range mc.Shared.Pages() {
		add(p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rank != out[j].rank {
			return out[i].rank > out[j].rank
		}
		return out[i].u < out[j].u
	})
	if len(out) > max {
		out = out[:max]
	}
	urls := make([]string, len(out))
	for i, r := range out {
		urls[i] = r.u
	}
	return urls
}

// fetchAs performs one GET under a specific identity.
func fetchAs(ctx context.Context, mc *core.ModuleContext, u, cookie string) (*core.Probe, error) {
	return mc.Client.Do(ctx, "GET", u, nil, map[string]string{"Cookie": cookie})
}

func matrixProbe(ctx context.Context, mc *core.ModuleContext, u string, hasB bool) error {
	// role A: the configured session (client default — no Cookie override)
	a, err := mc.FetchScoped(ctx, u)
	if err != nil {
		return nil // unreachable/skipped URLs are not matrix material
	}
	// anonymous
	if !mc.CanRequest(ctx) {
		return nil
	}
	anon, err := fetchAs(ctx, mc, u, "")
	if err != nil {
		return nil
	}
	aBody := detection.Normalize(a.Body)
	anonBody := detection.Normalize(anon.Body)
	anonSim := detection.Similarity(aBody, anonBody)

	role := "role A (configured session)"
	switch {
	case a.Status == 200 && anon.Status == 200 && anonSim >= 0.9:
		brain.Reason(mc, "conclusion", fmt.Sprintf("auth_matrix: %s — anonymous fetch returned HTTP 200 with a %.0f%%-identical body to %s: no access control on this URL", u, anonSim*100, role))
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Anonymous access to authenticated endpoint — %s", shortURL(u)),
			Severity: core.SevHigh,
			Asset:    u, URL: u, Kind: "auth-matrix-anonymous",
			Description: fmt.Sprintf("The authenticated session (%s) and a COMPLETELY UNAUTHENTICATED request both receive HTTP 200 with a %.0f%%-identical body on %s. Whatever this page exposes is public — any access control on it is decorative.", role, anonSim*100, u),
			Remediation: "Enforce authorization server-side on every privileged route; deny-by-default for unauthenticated requests.",
			Prior:       0.85, SimilarOK: true,
			Baseline: a, Payload: anon,
			Resend: func(rctx context.Context) (*core.Probe, error) { return fetchAs(rctx, mc, u, "") },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s should require a session", u),
				fmt.Sprintf("observation: role A %d vs anonymous %d, body similarity %.2f", a.Status, anon.Status, anonSim),
				"conclusion: the endpoint does not distinguish a valid session from none — access control missing",
			},
		})
	case a.Status == 200 && anon.Status != 200:
		brain.Reason(mc, "belief", fmt.Sprintf("auth_matrix: %s — anonymous fetch gets %d while %s gets %d: access control present at the anonymous boundary", u, anon.Status, role, a.Status))
	}

	if !hasB || !mc.CanRequest(ctx) {
		return nil
	}
	b, err := fetchAs(ctx, mc, u, mc.Settings.AuthCookieB)
	if err != nil {
		return nil
	}
	bSim := detection.Similarity(aBody, detection.Normalize(b.Body))
	switch {
	case a.Status == 200 && b.Status == 200 && bSim >= 0.9 && privilegedPathRe.MatchString(strings.ToLower(pathOf(u))):
		brain.Reason(mc, "conclusion", fmt.Sprintf("auth_matrix: %s — role A and role B both HTTP 200 with %.0f%%-identical bodies: the two configured sessions see the same privileged content", u, bSim*100))
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("No role separation between configured sessions — %s", shortURL(u)),
			Severity: core.SevMedium,
			Asset:    u, URL: u, Kind: "auth-matrix-no-separation",
			Description: fmt.Sprintf("Both configured session cookies receive HTTP 200 with %.0f%%-identical bodies on the privileged URL %s. If these cookies belong to DIFFERENT roles, per-role access control is not enforced; if they belong to the same role, this is expected and the finding can be triaged away.", bSim*100, u),
			Remediation: "Verify each privileged route checks the role claim server-side; test with genuinely different roles and diff the responses.",
			Prior:       0.6, SimilarOK: true,
			Baseline: a, Payload: b,
			Resend: func(rctx context.Context) (*core.Probe, error) { return fetchAs(rctx, mc, u, mc.Settings.AuthCookieB) },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s should differ between roles", u),
				fmt.Sprintf("observation: role A %d vs role B %d, body similarity %.2f", a.Status, b.Status, bSim),
				"conclusion: identical privileged content across both configured sessions — separation absent (or the cookies share a role)",
			},
		})
	case a.Status == 200 && b.Status != 200:
		brain.Reason(mc, "belief", fmt.Sprintf("auth_matrix: %s — role B gets %d where role A gets %d: role separation WORKS on this URL", u, b.Status, a.Status))
	case a.Status == 200 && b.Status == 200 && bSim < 0.9:
		brain.Reason(mc, "belief", fmt.Sprintf("auth_matrix: %s — both roles HTTP 200 but bodies differ %.0f%%: role-aware content rendered", u, (1-bSim)*100))
	}
	return nil
}

func pathOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Path
	}
	return raw
}
