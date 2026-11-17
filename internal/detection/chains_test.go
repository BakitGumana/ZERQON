package detection

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func finding(id, module, title, asset string) core.Finding {
	return core.Finding{
		ID: id, Module: module, Title: title, Asset: asset,
		Severity: core.SevMedium, Verdict: core.VerdictVulnerable,
	}
}

// TestChainBulkExtraction: IDOR + a heavy scan (no rate limits observed)
// produces the critical bulk-extraction narrative.
func TestChainBulkExtraction(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "Possible IDOR — id", "/items"),
		},
		Requests: 420,
	}
	chains := ChainFindings(in)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
	if !strings.Contains(chains[0].Title, "bulk data extraction") {
		t.Errorf("title = %q", chains[0].Title)
	}
	if chains[0].Severity != core.SevCritical {
		t.Errorf("severity = %s", chains[0].Severity)
	}
}

// TestChainRequiresBothIngredients: IDOR with a small/light scan (or any
// single finding alone) must NOT fire a chain.
func TestChainRequiresBothIngredients(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{finding("f1", "idor", "Possible IDOR", "/items")},
		Requests: 50, // light scan: rate limiting not evidenced
	}
	if chains := ChainFindings(in); len(chains) != 0 {
		t.Fatalf("single ingredient must not chain, got %d", len(chains))
	}
}

// TestChainCloudTakeover: SSRF + AWS fingerprint → cloud narrative.
func TestChainCloudTakeover(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "ssrf", "SSRF — server fetched attacker URL", "/fetch"),
		},
		Profile: &core.TargetModel{Target: "x", Tech: []core.TechEntry{{Name: "AWS ELB"}}},
	}
	chains := ChainFindings(in)
	if len(chains) != 1 || !strings.Contains(chains[0].Title, "cloud") {
		t.Fatalf("expected cloud takeover chain, got %+v", chains)
	}
}

// TestChainAdminTakeoverTwoBranches: reset-poisoning alone fires; xss +
// cookie-flags fires; neither alone (xss only) does not.
func TestChainAdminTakeoverTwoBranches(t *testing.T) {
	poisonOnly := ChainInput{Findings: []core.Finding{finding("f1", "reset_poison", "Password-reset poisoning", "/reset")}}
	if got := ChainFindings(poisonOnly); len(got) != 1 {
		t.Fatalf("reset poisoning alone should fire the takeover chain")
	}
	xssOnly := ChainInput{Findings: []core.Finding{finding("f1", "xss", "Reflected XSS", "/s")}}
	if got := ChainFindings(xssOnly); len(got) != 0 {
		t.Fatalf("xss without cookie findings must not fire the takeover chain")
	}
	both := ChainInput{Findings: []core.Finding{
		finding("f1", "xss", "Reflected XSS", "/s"),
		finding("f2", "headers", "Cookie sid missing httponly", "/"),
	}}
	if got := ChainFindings(both); len(got) != 1 {
		t.Fatalf("xss + cookie flags should fire the takeover chain, got %d", len(got))
	}
}

// TestChainDedup: the same rule never emits twice.
func TestChainDedup(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "IDOR a", "/a"),
			finding("f2", "idor", "IDOR b", "/b"),
		},
		Requests: 500,
	}
	if got := ChainFindings(in); len(got) != 1 {
		t.Fatalf("duplicate chains emitted: %d", len(got))
	}
}

// TestChainDeterministic: stable output across runs (sorted findings).
func TestChainDeterministic(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			finding("f1", "idor", "IDOR", "/a"),
			finding("f2", "exposed_files", "Exposed /.env", "/.env"),
			finding("f3", "cve", "Version disclosure: PHP/5.4", "server"),
		},
		Requests: 300,
	}
	a := ChainFindings(in)
	b := ChainFindings(in)
	if len(a) != len(b) {
		t.Fatalf("non-deterministic chain count: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Title != b[i].Title {
			t.Errorf("chain %d differs: %q vs %q", i, a[i].Title, b[i].Title)
		}
	}
}

// TestChainFilteredIngredientNeverCritical (audit H-7): a chain built
// from a FILTERED ingredient must never report "vulnerable critical" —
// the audit's worst-case integrity failure.
func TestChainFilteredIngredientNeverCritical(t *testing.T) {
	in := ChainInput{
		Findings: []core.Finding{
			{ID: "f1", Module: "idor", Title: "Possible IDOR", Asset: "/items",
				Severity: core.SevHigh, Verdict: core.VerdictFiltered, Confidence: 0.3},
		},
		Requests: 500,
	}
	chains := ChainFindings(in)
	for _, c := range chains {
		if c.Severity == core.SevCritical && strings.Contains(strings.Join(c.Reasoning, " "), "filtered") {
			t.Errorf("filtered ingredient inflated chain to critical: %+v", c)
		}
	}
}
