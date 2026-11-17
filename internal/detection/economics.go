package detection

// Impact economics (Session 3b): the workspace's asset-value context
// ("fintech LMS holding 40,000 student PII records") turns chain
// narratives from abstract severity labels into concrete breach value.
// A "medium" IDOR that exposes 40,000 PII records leads with the 40,000
// records, not the label â€” this is how an attacker (and a defender's
// budget holder) actually ranks findings.
//
// All logic is deterministic keyword classification over the free-text
// context the hunter typed into the workspace. No AI, no network.

import (
	"fmt"
	"sort"
	"strings"
)

// ImpactTier classifies what an attacker would actually monetize.
type ImpactTier struct {
	Name string
	Rank int // higher = more directly monetizable
}

var (
	TierFinancial      = ImpactTier{"financial", 4}      // money movement: payments, cards, invoices
	TierPII            = ImpactTier{"pii", 3}            // personal data: records, students, patients
	TierInfrastructure = ImpactTier{"infrastructure", 2} // systems access: admin, deploy, IAM
	TierGeneral        = ImpactTier{"general", 1}        // no asset context given
)

// tierKeywords: deterministic classification. First match list that hits
// wins; financial beats pii beats infrastructure when several hit because
// money is the most liquid end state.
var tierKeywords = []struct {
	tier  ImpactTier
	words []string
}{
	{TierFinancial, []string{"payment", "checkout", "invoice", "billing", "bank", "card", "transaction", "money", "crypto", "wallet", "payout", "revenue", "fintech", "financial"}},
	{TierPII, []string{"pii", "personal data", "student", "customer", "patient", "member", "records", "employee", "identity", "citizen", "health", "medical", "users'", "user data", "email list", "subscriber", "lms", "school", "university"}},
	{TierInfrastructure, []string{"internal", "infrastructure", "server", "admin panel", "deploy", "ci/cd", "pipeline", "vpn", "iam", "cloud account", "source code", "repository", "hosting"}},
}

// ClassifyTiers returns every tier the asset context supports, most
// monetizable first. Empty context â†’ general.
func ClassifyTiers(assetContext string) []ImpactTier {
	ctx := strings.ToLower(assetContext)
	if strings.TrimSpace(ctx) == "" {
		return []ImpactTier{TierGeneral}
	}
	var out []ImpactTier
	for _, tk := range tierKeywords {
		for _, w := range tk.words {
			if strings.Contains(ctx, w) {
				out = append(out, tk.tier)
				break
			}
		}
	}
	if len(out) == 0 {
		return []ImpactTier{TierGeneral}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rank > out[j].Rank })
	// dedupe
	seen := map[string]bool{}
	var dedup []ImpactTier
	for _, t := range out {
		if !seen[t.Name] {
			seen[t.Name] = true
			dedup = append(dedup, t)
		}
	}
	return dedup
}

// PrimaryTier is the single most monetizable tier for the context.
func PrimaryTier(assetContext string) ImpactTier {
	tiers := ClassifyTiers(assetContext)
	return tiers[0]
}

// monetization phrases: how the attacker converts the access into value,
// per tier. These are the narrative lead, not the severity label.
var monetization = map[string]string{
	"financial":      "an attacker monetizes this directly through payment fraud, invoice manipulation or data ransom",
	"pii":            "an attacker monetizes this by bulk-harvesting the records for identity fraud, phishing lists or a breach sale",
	"infrastructure": "an attacker monetizes this by pivoting from systems access into persistence, ransomware staging or further internal compromise",
	"general":        "an attacker monetizes this the usual way: access â†’ data â†’ resale or extortion",
}

// impactLead builds the narrative OPENING for a chain, asset-value
// weighted. The plan's example: "this IDOR exposes 40,000 student PII
// records" leads the narrative â€” the tier and the context phrase do that.
func impactLead(assetContext string) string {
	tier := PrimaryTier(assetContext)
	ctx := strings.TrimSpace(assetContext)
	if ctx == "" {
		return fmt.Sprintf("Impact first: %s.", monetization[tier.Name])
	}
	return fmt.Sprintf("Impact first: this target holds %q â€” %s.", ctx, monetization[tier.Name])
}

// ---- Kill-chain classification (Session 3f) ----

// KillStage tags where a breach narrative sits in the kill chain.
type KillStage string

const (
	StageInitialAccess KillStage = "initial-access"
	StageEscalation    KillStage = "escalation"
	StagePersistence   KillStage = "persistence"
	StageImpact        KillStage = "impact"
)

// stageHelp is the one-liner the report's kill-chain section uses.
var stageHelp = map[KillStage]string{
	StageInitialAccess: "an entry door: how the attacker first gets in",
	StageEscalation:    "a step up: from access to more access (accounts, admin, cloud)",
	StagePersistence:   "a foothold: the attacker stays after remediation misses it",
	StageImpact:        "a monetizable end state: data leaves, money moves, systems break",
}
