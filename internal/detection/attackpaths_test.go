package detection

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TestAttackScenarioCoverage: every major kind family produces a
// non-empty, evidence-referencing, defender-closing path.
func TestAttackScenarioCoverage(t *testing.T) {
	kinds := []string{
		"sqli-error:id", "sqli-boolean:id", "sqli-time:id",
		"xss-reflected:q", "dom-xss:hash", "idor:record", "ssti:tpl",
		"proto-pollution:cfg", "mass-assign:role", "ip-trust-bypass",
		"header-reflection", "reset-poisoning", "race-condition",
		"open-redirect:next", "cors-reflected-origin", "ssrf-aws-metadata:url",
		"csrf-missing", "env-file", "playbook:/wp-json/wp/v2/users",
		"missing-header:csp", "unknown-kind:whatever",
	}
	for _, kind := range kinds {
		cand := &core.Candidate{
			Kind: kind, Asset: "/x", URL: "https://t.example/x?a=1",
			Title: "Test finding", Description: "d",
			Payload: &core.Probe{Status: 200, Body: "evidence"},
		}
		steps := AttackScenario(cand)
		if len(steps) < 3 {
			t.Errorf("%s: only %d steps", kind, len(steps))
			continue
		}
		last := steps[len(steps)-1]
		if !strings.Contains(last, "Defender priority") {
			t.Errorf("%s: last step must be the defender priority, got %q", kind, last)
		}
		joined := strings.Join(steps, " ")
		if !strings.Contains(joined, "https://t.example/x") && !strings.Contains(joined, "/x") {
			t.Errorf("%s: scenario must reference the finding's URL", kind)
		}
	}
}

// TestAttackScenarioEngineNamed: the sqli-error path carries the engine
// name from the title into the narrative.
func TestAttackScenarioEngineNamed(t *testing.T) {
	cand := &core.Candidate{
		Kind: "sqli-error:id", Asset: "/items", URL: "https://t/items?id=1'",
		Title: "SQL injection (error-based, mysql) — id", Description: "d",
	}
	joined := strings.Join(AttackScenario(cand), " ")
	if !strings.Contains(joined, "mysql") {
		t.Errorf("engine name should appear in the scenario: %s", joined)
	}
}
