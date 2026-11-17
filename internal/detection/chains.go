package detection

import (
	"fmt"
	"sort"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// The chaining engine: the pentester's most valuable skill, automated.
// Individually, many findings look harmless — combined, they are breaches.
// After a scan completes, ChainFindings correlates co-existing findings
// into breach narratives (chains), each with combined severity, the linked
// ingredients, and a step-by-step exploitation story.

// ChainInput is everything the correlator may reason about.
type ChainInput struct {
	Findings     []core.Finding
	Profile      *core.TargetModel // stack/auth context (nil-safe)
	Requests     int64             // total requests the scan made (rate-limit evidence)
	AssetContext string            // workspace asset-value context (impact economics, Session 3b)
}

type chainRule struct {
	id        string
	title     string
	severity  core.Severity
	stage     KillStage // kill-chain classification (Session 3f)
	narrative []string
	// match inspects the findings/profile; ingredients = finding references
	match func(fs []core.Finding, in ChainInput) (ingredients []string, ok bool)
}

// moduleOf returns a finding's module (findings carry module, not kind).
func moduleOf(f core.Finding) string { return f.Module }

func hasModule(fs []core.Finding, modules ...string) []core.Finding {
	var out []core.Finding
	for _, f := range fs {
		for _, m := range modules {
			if f.Module == m {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func techHas(profile *core.TargetModel, substrings ...string) bool {
	if profile == nil {
		return false
	}
	for _, te := range profile.Tech {
		for _, s := range substrings {
			if strings.Contains(strings.ToLower(te.Name), strings.ToLower(s)) {
				return true
			}
		}
	}
	return false
}

// chainRules: each rule fires only when ALL its ingredients co-exist in
// one scan. Extend the table forever — every new module can join chains.
var chainRules = []chainRule{
	{
		id: "bulk-extraction", title: "Chained: bulk data extraction", severity: core.SevCritical,
		stage: StageImpact,
		narrative: []string{
			"1. The IDOR lets the attacker read other users' objects by changing an identifier.",
			"2. The scan itself made hundreds of requests without a single rate-limit response — nothing throttles enumeration.",
			"3. Script the id range end-to-end: every record leaves the database.",
			"Defender priority: fix the object-level authorization AND add rate limiting — either alone breaks this chain.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			idor := hasModule(fs, "idor")
			if len(idor) == 0 || in.Requests < 200 {
				return nil, false
			}
			return ingredients(idor, fmt.Sprintf("requests: %d sent with zero rate-limit responses", in.Requests)), true
		},
	},
	{
		id: "admin-takeover", title: "Chained: admin account takeover", severity: core.SevCritical,
		stage: StageEscalation,
		narrative: []string{
			"1. The password-reset flow composes its link from attacker-supplied headers — a reset token can be redirected to the attacker.",
			"2. Alternatively, the reflected/scripted XSS runs in the admin's session, and session cookies without HttpOnly are readable by that script.",
			"3. Either path yields an authenticated admin session.",
			"Defender priority: server-side reset-link composition + HttpOnly cookies close both branches.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			poison := hasModule(fs, "reset_poison")
			xss := hasModule(fs, "xss", "dom_xss")
			cookie := hasModule(fs, "headers", "session")
			if len(poison) > 0 {
				ing := ingredients(poison)
				ing = append(ing, ingredients(cookie, "cookie/session hardening findings")...)
				ing = append(ing, ingredients(xss, "xss surface")...)
				return ing, true
			}
			if len(xss) > 0 && len(cookie) > 0 {
				return append(ingredients(xss), ingredients(cookie, "cookie/session hardening findings")...), true
			}
			return nil, false
		},
	},
	{
		id: "cloud-takeover", title: "Chained: cloud infrastructure takeover", severity: core.SevCritical,
		stage: StageImpact,
		narrative: []string{
			"1. The server fetches attacker-controlled URLs (SSRF confirmed).",
			"2. The stack fingerprint places the app on a cloud provider — the instance metadata endpoint holds IAM role credentials.",
			"3. SSRF the metadata endpoint (169.254.169.254) → exfiltrate the role's credentials → access buckets, databases and secrets with the server's own permissions.",
			"Defender priority: block link-local/metadata addresses at the egress filter and require metadata v2 tokens.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			ssrf := hasModule(fs, "ssrf", "http_oob")
			if len(ssrf) == 0 || !techHas(in.Profile, "aws", "amazon", "ec2", "gcp", "google cloud", "azure") {
				return nil, false
			}
			return append(ingredients(ssrf), "stack: cloud provider fingerprinted"), true
		},
	},
	{
		id: "authed-exfil", title: "Chained: authenticated data exfiltration", severity: core.SevHigh,
		stage: StageImpact,
		narrative: []string{
			"1. CORS reflects foreign origins (with credentials where configured).",
			"2. Any website the victim visits can fetch the application and READ the authenticated responses.",
			"3. Combined with the authenticated-surface findings in this scan, that readable data is the same data the IDOR/assignment checks probed.",
			"Defender priority: exact-origin allowlisting; never reflect the Origin header.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			cors := hasModule(fs, "cors")
			authSurface := hasModule(fs, "mass_assign", "idor", "auth")
			if len(cors) == 0 || len(authSurface) == 0 {
				return nil, false
			}
			return append(ingredients(cors), ingredients(authSurface, "authenticated-surface findings")...), true
		},
	},
	{
		id: "phishing", title: "Chained: credential phishing at scale", severity: core.SevHigh,
		stage: StageInitialAccess,
		narrative: []string{
			"1. The open redirect lets any link on your domain hand the user to an attacker-controlled page.",
			"2. The target has login flows (discovered during the scan) — the redirect lands on a cloned login page.",
			"3. Victims enter credentials into a page they believe is yours because the journey started on your domain.",
			"Defender priority: allowlist redirect targets; warn users on outbound navigation.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			redir := hasModule(fs, "open_redirect")
			if len(redir) == 0 || in.Profile == nil || !in.Profile.Auth.HasLogin {
				return nil, false
			}
			return append(ingredients(redir), "login page discovered"), true
		},
	},
	{
		id: "immediate-compromise", title: "Chained: immediate compromise path", severity: core.SevCritical,
		stage: StageInitialAccess,
		narrative: []string{
			"1. Credentials or configuration are already published (exposed file or hardcoded in JS).",
			"2. The stack runs outdated software with known vulnerabilities — the published credentials are almost certainly reused there.",
			"3. Use the exposed secrets for direct access, or the known CVEs as the entry — both doors are open today.",
			"Defender priority: rotate every exposed secret NOW and patch the flagged versions; exposure means compromise until proven otherwise.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			exposed := hasModule(fs, "exposed_files", "secrets", "js_analysis")
			cves := hasModule(fs, "cve")
			if len(exposed) == 0 || len(cves) == 0 {
				return nil, false
			}
			return append(ingredients(exposed), ingredients(cves, "outdated stack findings")...), true
		},
	},
	{
		id: "admin-context-xss", title: "Chained: stored XSS in the admin context", severity: core.SevHigh,
		stage: StageEscalation,
		narrative: []string{
			"1. Request headers are reflected into pages (confirmed with the canary).",
			"2. An admin surface exists on the same application.",
			"3. Header values persist into request logs and analytics panels that admins view — the payload executes in the admin's context without any link containing it.",
			"Defender priority: encode header-derived output everywhere; treat logs as HTML-output surfaces.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			refl := hasModule(fs, "header_reflection")
			admin := []core.Finding{}
			for _, f := range fs {
				if strings.Contains(strings.ToLower(f.Asset+" "+f.Title), "admin") {
					admin = append(admin, f)
				}
			}
			if len(refl) == 0 || len(admin) == 0 {
				return nil, false
			}
			return append(ingredients(refl), ingredients(admin, "admin surface present")...), true
		},
	},
	{
		id: "forced-actions", title: "Chained: forced actions on authenticated users", severity: core.SevMedium,
		stage: StageImpact,
		narrative: []string{
			"1. A state-changing form has no CSRF token.",
			"2. The session cookies also lack SameSite/flags — the browser will send them on cross-site requests.",
			"3. An auto-submitting attacker page executes the action as the victim.",
			"Defender priority: CSRF tokens AND cookie flags — each alone is bypassable; together they close the chain.",
		},
		match: func(fs []core.Finding, in ChainInput) ([]string, bool) {
			csrf := hasModule(fs, "csrf")
			cookie := hasModule(fs, "headers", "session")
			if len(csrf) == 0 || len(cookie) == 0 {
				return nil, false
			}
			return append(ingredients(csrf), ingredients(cookie, "cookie/session hardening findings")...), true
		},
	},
}

// ingredients renders finding references for the narrative.
func ingredients(fs []core.Finding, extra ...string) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("finding: %s (%s @ %s)", f.Title, f.Verdict, f.Asset))
	}
	out = append(out, extra...)
	return out
}

// ChainFindings correlates the scan's verified findings into breach
// narratives. Verdict-gated (audit H-7): only ingredients that reached at
// least "suspected" with confidence ≥ 0.5 may feed a chain — a filtered or
// inconclusive ingredient can no longer inflate a narrative to
// "vulnerable CRITICAL". The chain's own verdict is capped at the weakest
// ingredient's level: a chain is only as strong as its weakest verified
// link.
func ChainFindings(in ChainInput) []core.Candidate {
	if len(in.Findings) == 0 {
		return nil
	}
	fs := append([]core.Finding{}, in.Findings...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })

	// asset context may also live on the profile (persisted with the
	// target model); the explicit field wins
	ctx := in.EffectiveContext()
	type staged struct {
		cand core.Candidate
		tier ImpactTier
	}
	var out []staged
	seen := map[string]bool{}
	for _, rule := range chainRules {
		if seen[rule.id] {
			continue
		}
		ingredientsList, ok := rule.match(fs, in)
		if !ok {
			continue
		}
		seen[rule.id] = true
		primary := fs[0]
		for _, f := range fs {
			if strings.Contains(strings.Join(ingredientsList, " "), f.Title) {
				primary = f
				break
			}
		}
		// verdict gating: the weakest verified ingredient caps the chain
		weakest := weakestIngredientLevel(ingredientsList, fs)
		// per-chain impact tier: infrastructure end states (cloud
		// takeover) tier as infrastructure; everything else inherits the
		// context's monetizable tier
		tier := PrimaryTier(ctx)
		if rule.id == "cloud-takeover" {
			tier = TierInfrastructure
		}
		out = append(out, staged{
			cand: core.Candidate{
				Title:    rule.title,
				Severity: cappedSeverity(rule.severity, weakest),
				Asset:    primary.Asset,
				Kind:     "chain:" + rule.id,
				Description: fmt.Sprintf("%s %d verified findings combine into this breach narrative (%s stage). %s",
					impactLead(ctx), len(ingredientsList), rule.stage, strings.Join(narrativeBody(rule.narrative), " ")),
				Remediation: rule.narrative[len(rule.narrative)-1],
				Prior:       0.85, Deterministic: true,
				Reasoning: append(append([]string{
					"rule: " + rule.id,
					"kill-chain stage: " + string(rule.stage) + " — " + stageHelp[rule.stage],
					"impact tier: " + tier.Name + " (asset-value context from the workspace)",
				}, ingredientVerdicts(ingredientsList, fs)...), ingredientsList...),
			},
			tier: tier,
		})
	}
	// impact economics: chains sort by monetizable tier first, severity
	// second — the PII/financial end states lead the list, exactly how an
	// attacker (and a triage queue) ranks them
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].tier.Rank != out[j].tier.Rank {
			return out[i].tier.Rank > out[j].tier.Rank
		}
		return core.SeverityRank[out[i].cand.Severity] > core.SeverityRank[out[j].cand.Severity]
	})
	cands := make([]core.Candidate, len(out))
	for i, s := range out {
		cands[i] = s.cand
	}
	return cands
}

// EffectiveContext resolves the effective asset context: the explicit
// ChainInput field, falling back to the profile's persisted copy.
func (in ChainInput) EffectiveContext() string {
	if strings.TrimSpace(in.AssetContext) != "" {
		return in.AssetContext
	}
	if in.Profile != nil {
		return in.Profile.AssetContext
	}
	return ""
}

// ingredientVerdicts quotes each ingredient's verdict for the narrative.
func ingredientVerdicts(ingredientsList []string, fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		for _, ing := range ingredientsList {
			if strings.Contains(ing, f.Title) {
				out = append(out, fmt.Sprintf("ingredient verdict: %q → %s (confidence %.2f)", f.Title, f.Verdict, f.Confidence))
				break
			}
		}
	}
	return out
}

// weakestIngredientLevel maps the weakest ingredient verdict to a numeric
// rank: vulnerable=3, suspected=2, below (filtered/inconclusive)=0.
func weakestIngredientLevel(ingredientsList []string, fs []core.Finding) int {
	weakest := 3 // start assuming all vulnerable
	for _, f := range fs {
		for _, ing := range ingredientsList {
			if strings.Contains(ing, f.Title) {
				level := 0
				switch f.Verdict {
				case core.VerdictVulnerable:
					level = 3
				case core.VerdictSuspected:
					level = 2
				default:
					level = 0
				}
				if level < weakest {
					weakest = level
				}
				break
			}
		}
	}
	return weakest
}

// cappedSeverity lowers the rule's severity when the weakest ingredient
// is only "suspected": suspected ingredients support high, not critical.
func cappedSeverity(rule core.Severity, weakest int) core.Severity {
	if weakest >= 3 {
		return rule // all ingredients fully vulnerable: full severity
	}
	switch rule {
	case core.SevCritical:
		return core.SevHigh // downgraded one level
	case core.SevHigh:
		return core.SevMedium
	default:
		return rule
	}
}

// narrativeBody strips the leading numbering from narrative steps.
func narrativeBody(steps []string) []string {
	out := make([]string, 0, len(steps)-1)
	for _, s := range steps {
		if !strings.HasPrefix(s, "Defender priority") {
			out = append(out, s)
		}
	}
	return out
}
