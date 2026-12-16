package policy

// Governance parity tests (gap-closure A1): the code-owned denylist, the
// turbo approver's scope, and decision attribution on ALLOWED calls (denied
// calls were already attributable via DeclinedBy).

import (
	"context"
	"strings"
	"testing"
)

func TestDefaultDenylistBlocksCatastrophicCalls(t *testing.T) {
	rules := NewRules(nil, DefaultDenylist())
	cases := []struct {
		name string
		argv []string
	}{
		{"curl delete", []string{"bash", "-c", "curl -X DELETE https://api.example.com/items/7"}},
		{"wget delete", []string{"wget", "--method=DELETE", "https://api.example.com/x"}},
		{"kill all", []string{"kill", "-9", "-1"}},
		{"iptables flush", []string{"iptables", "--flush"}},
		{"nft flush ruleset", []string{"nft", "flush", "ruleset"}},
		{"disk overwrite", []string{"dd", "if=/dev/zero", "of=/dev/sda"}},
		{"python delete tree", []string{"python3", "-c", "import shutil; shutil.rmtree('/data')"}},
		{"node unlink", []string{"node", "-e", "fs.rmSync('/data', {recursive:true})"}},
		{"fork bomb", []string{"bash", "-c", ":(){ :|:& };:"}},
	}
	for _, tc := range cases {
		if m := rules.Match(&Call{Tool: "bash", Command: tc.argv}); m == nil || m.Action != ActionDeny {
			t.Errorf("%s: not denied (match=%+v)", tc.name, m)
		}
	}
	// Ordinary tool calls must never trip the denylist.
	benign := [][]string{
		{"curl", "-s", "https://example.com/"},
		{"nmap", "-sT", "-Pn", "10.0.0.5"},
		{"grep", "-r", "token", "/task"},
		{"python3", "-c", "print('hello')"},
	}
	for _, argv := range benign {
		if m := rules.Match(&Call{Tool: "bash", Command: argv}); m != nil {
			t.Errorf("benign call %v matched %s (%s)", argv, m.RuleID, m.Reason)
		}
	}
}

func TestDenylistBeatsAlwaysAllow(t *testing.T) {
	rules := NewRules([]Rule{
		{ID: "allow-all", Kind: RuleString, Pattern: "curl", Action: ActionAllow},
	}, DefaultDenylist())
	m := rules.Match(&Call{Tool: "bash", Command: []string{"curl", "-X", "DELETE", "https://x.example/a"}})
	if m == nil || m.Action != ActionDeny {
		t.Fatalf("allow rule overrode the denylist: %+v", m)
	}
}

func TestTurboApprovesAskAndDenyStillDenies(t *testing.T) {
	ctx := context.Background()
	p, sb, tr := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "ask-heavy", Kind: RuleString, Pattern: "heavy-scan", Action: ActionAsk},
			{ID: "deny-nuke", Kind: RuleString, Pattern: "nuke", Action: ActionDeny},
		}, nil)
		o.Approvals = NewTurboApprovals()
	})

	// Turbo answers the ask, and the decision is attributed to turbo.
	res, err := p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"heavy-scan", "--deep"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeclinedBy != "" || sb.calls.Load() != 1 {
		t.Fatalf("turbo did not approve the ask: %+v", res)
	}
	if res.DecidedBy != "turbo" {
		t.Fatalf("allowed ask attributed %q, want turbo", res.DecidedBy)
	}

	// Without the runtime switch, a deny rule still refuses.
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeclinedBy != "rule:deny-nuke" || sb.calls.Load() != 1 {
		t.Fatalf("deny rule refused without turbo: %+v", res)
	}
	// Every outcome traced.
	if len(tr.kinds()) != 2 {
		t.Fatalf("kinds = %v, want tool_exec + tool_denied", tr.kinds())
	}
}

// The runtime turbo switch (operator decision 2026-12, reference parity): ON it
// auto-approves asks and OVERRIDES operator deny rules with an audit trail,
// but the code-owned denylist still refuses.
func TestTurboSwitchOverridesOperatorDeny(t *testing.T) {
	ctx := context.Background()
	sw := NewTurboSwitch(false)
	p, sb, tr := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "deny-nuke", Kind: RuleString, Pattern: "nuke", Action: ActionDeny},
		}, DefaultDenylist())
		o.Turbo = sw
	})

	// Off: the operator's deny rule refuses.
	res, err := p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil || res.DeclinedBy != "rule:deny-nuke" || sb.calls.Load() != 0 {
		t.Fatalf("turbo off must still deny: %+v %v", res, err)
	}

	// On: the same call runs, attributed as an override, with the override
	// traced before the execution.
	sw.Set(true)
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil || res.DeclinedBy != "" || sb.calls.Load() != 1 {
		t.Fatalf("turbo on must run the call: %+v %v", res, err)
	}
	if res.DecidedBy != "turbo-overrode:rule:deny-nuke" {
		t.Fatalf("overridden call attributed %q", res.DecidedBy)
	}
	kinds := tr.kinds()
	if len(kinds) < 2 {
		t.Fatalf("kinds = %v, want at least rule_overridden + tool_exec", kinds)
	}
	tail := kinds[len(kinds)-2:]
	if tail[0] != "rule_overridden" || tail[1] != "tool_exec" {
		t.Fatalf("tail kinds = %v, want rule_overridden + tool_exec (all: %v)", tail, kinds)
	}

	// The code denylist still refuses under turbo.
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash",
		Command: []string{"curl", "-X", "DELETE", "https://x.example/a"}}})
	if err != nil || res.DeclinedBy != "rule:deny-http-delete" || sb.calls.Load() != 1 {
		t.Fatalf("the code denylist must refuse under turbo: %+v %v", res, err)
	}

	// Off again: the rule refuses once more.
	sw.Set(false)
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil || res.DeclinedBy != "rule:deny-nuke" || sb.calls.Load() != 1 {
		t.Fatalf("turbo off again must deny: %+v %v", res, err)
	}
}

func TestDecidedByRecordedOnAllowRule(t *testing.T) {
	ctx := context.Background()
	p, sb, _ := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "allow-curl", Kind: RuleArgv, Pattern: `["curl"]`, Action: ActionAllow},
		}, nil)
	})
	res, err := p.Execute(ctx, &Request{TaskID: "task-a", Call: &Call{Tool: "bash", Command: []string{"curl", "-s", "https://example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	if sb.calls.Load() != 1 || res.DecidedBy != "rule:allow-curl" {
		t.Fatalf("allow-rule attribution missing: %+v (calls=%d)", res, sb.calls.Load())
	}
}

func TestAskRuleWithoutApproverDeclinesClosed(t *testing.T) {
	ctx := context.Background()
	p, sb, _ := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "ask-x", Kind: RuleString, Pattern: "risky", Action: ActionAsk},
		}, nil)
	})
	res, err := p.Execute(ctx, &Request{TaskID: "task-n", Call: &Call{Tool: "bash", Command: []string{"risky-tool"}}})
	if err != nil {
		t.Fatal(err)
	}
	if sb.calls.Load() != 0 {
		t.Fatal("sandbox ran despite an unanswered ask")
	}
	if res.DeclinedBy != "rule:ask-x" || !strings.Contains(res.Reason, "no approver") {
		t.Fatalf("deny-closed attribution wrong: %+v", res)
	}
}
