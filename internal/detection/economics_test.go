package detection

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestClassifyTiers pins the deterministic asset-value classification.
func TestClassifyTiers(t *testing.T) {
	cases := []struct {
		ctx  string
		want ImpactTier
	}{
		{"LMS holding 40,000 student PII records", TierPII},
		{"payment processing platform with card flows", TierFinancial},
		{"internal admin panel for the hosting stack", TierInfrastructure},
		{"", TierGeneral},
		{"a blog", TierGeneral},
	}
	for _, c := range cases {
		if got := PrimaryTier(c.ctx); got.Name != c.want.Name {
			t.Errorf("PrimaryTier(%q) = %s, want %s", c.ctx, got.Name, c.want.Name)
		}
	}
}

// TestChainImpactLeadPinsAssetValue (Session 3b): with a workspace asset
// context, the chain narrative must OPEN with the asset-value-weighted
// impact statement — "this IDOR exposes 40,000 student PII records" leads,
// not "medium severity".
func TestChainImpactLeadPinsAssetValue(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "IDOR on /items", "/items"),
			finding("f2", "exposed_files", "Exposed /.env", "/.env"),
			finding("f3", "cve", "Version disclosure: PHP/5.4", "server"),
		},
		Requests:     300,
		AssetContext: "LMS holding 40,000 student PII records",
	}
	chains := ChainFindings(in)
	if len(chains) == 0 {
		t.Fatal("expected chains")
	}
	// every chain narrative opens with the asset value
	for _, c := range chains {
		if !strings.Contains(c.Description, "40,000 student PII records") {
			t.Errorf("chain %q does not lead with asset value: %s", c.Title, c.Description)
		}
		if !strings.Contains(c.Description, "Impact first:") {
			t.Errorf("chain %q missing impact-first lead", c.Title)
		}
	}
	// kill-chain + impact tier recorded in reasoning
	joined := strings.Join(chains[0].Reasoning, " ")
	if !strings.Contains(joined, "kill-chain stage:") || !strings.Contains(joined, "impact tier: pii") {
		t.Errorf("reasoning missing kill-chain/impact-tier tagging: %s", joined)
	}
}

// TestChainNoContextKeepsGeneralTier: without a workspace context the
// general tier applies and no fake specificity is invented.
func TestChainNoContextKeepsGeneralTier(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "IDOR on /items", "/items"),
			finding("f2", "exposed_files", "Exposed /.env", "/.env"),
			finding("f3", "cve", "Version disclosure: PHP/5.4", "server"),
		},
		Requests: 300,
	}
	chains := ChainFindings(in)
	if len(chains) == 0 {
		t.Fatal("expected chains")
	}
	joined := strings.Join(chains[0].Reasoning, " ")
	if !strings.Contains(joined, "impact tier: general") {
		t.Errorf("expected general tier without context: %s", joined)
	}
	if strings.Contains(chains[0].Description, `this target holds`) {
		t.Errorf("no context: narrative must not invent an asset description: %s", chains[0].Description)
	}
}

// TestChainKillChainStages (Session 3f): each chain carries its kill-chain
// stage, and entry-door stages exist alongside end-state stages.
func TestChainKillChainStages(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "IDOR on /items", "/items"),
			finding("f2", "exposed_files", "Exposed /.env", "/.env"),
			finding("f3", "cve", "Version disclosure: PHP/5.4", "server"),
		},
		Requests: 300,
	}
	chains := ChainFindings(in)
	stages := map[string]bool{}
	for _, c := range chains {
		for _, r := range c.Reasoning {
			if strings.HasPrefix(r, "kill-chain stage: ") {
				stages[stageField(r)] = true
			}
		}
	}
	if !stages["initial-access"] || !stages["impact"] {
		t.Errorf("expected initial-access and impact stages, got %v", stages)
	}
}

// stageField extracts the stage word from a "kill-chain stage: X — help" line.
func stageField(line string) string {
	rest := strings.TrimPrefix(line, "kill-chain stage: ")
	if i := strings.Index(rest, " —"); i >= 0 {
		return rest[:i]
	}
	return rest
}
