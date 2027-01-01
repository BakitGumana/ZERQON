package policy

import (
	"context"
	"testing"
)

// The chat prompt tells models to call bash as ["sh","-c","..."], so the
// command string has to meet the same rules as a direct call.
func TestInlineShellCommandIsClassified(t *testing.T) {
	rules := NewRules(DefaultAsklist(), nil)
	cases := []struct {
		name string
		argv []string
		ask  bool
	}{
		{"sh -c", []string{"sh", "-c", "sqlmap -u x"}, true},
		{"absolute shell, combined flags", []string{"/bin/bash", "-lc", "cd /tmp && sqlmap -u x"}, true},
		{"option with a value", []string{"bash", "-euo", "pipefail", "-c", "sqlmap -u x"}, true},
		{"option after -c", []string{"bash", "-c", "-e", "sqlmap -u x"}, true},
		{"wrapped shell", []string{"timeout", "30", "bash", "-c", "sqlmap -u x"}, true},
		{"harmless pipeline", []string{"sh", "-c", "curl -s x | grep title"}, false},
		{"script file arguments", []string{"bash", "run.sh", "-c", "sqlmap"}, false},
		{"plain command", []string{"curl", "-s", "x"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := rules.Match(&Call{Tool: "bash", Command: c.argv})
			if got := m != nil && m.Action == ActionAsk; got != c.ask {
				t.Fatalf("match = %+v, want ask=%t", m, c.ask)
			}
		})
	}
}

// A denied call is refused before the operator is asked about its target.
func TestDenyRuleSettlesBeforeTheScopeAsk(t *testing.T) {
	ap := &scopeApprovals{approve: true}
	p := newPipelineForScope(t, NewScopeGate(true, []string{"in.example"}), ap)
	p.rules = NewRules([]Rule{{ID: "no-out", Kind: RuleString, Pattern: "out.example", Action: ActionDeny}}, nil)
	res, err := p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "rule:no-out" || len(ap.asks) != 0 {
		t.Fatalf("res=%+v err=%v asks=%v", res, err, ap.asks)
	}
}
