package policy

// Governance parity tests (gap-closure A1): turbo's scope and decision
// attribution on ALLOWED calls (denied calls were already attributable via
// DeclinedBy).
//
// The code-owned hard denylist is RETIRED (operator decision 2026-12):
// nothing is refused unconditionally anymore - the asklist, the operator's
// own rules, the sandbox boundary and the budget gate are the remaining
// walls. TestNoCodeDenylist pins that posture.

import (
	"context"
	"strings"
	"testing"
)

// TestNoCodeDenylist pins the retired denylist: a call that used to be
// code-denied (curl -X DELETE on the target - a normal authorized-pentest
// action) now matches no rule and proceeds, subject to the operator's own
// rules, the asklist, the sandbox and the budget gate.
func TestNoCodeDenylist(t *testing.T) {
	rules := NewRules(nil, nil)
	cases := [][]string{
		{"bash", "-c", "curl -X DELETE https://api.example.com/items/7"},
		{"wget", "--method=DELETE", "https://api.example.com/x"},
		{"kill", "-9", "-1"},
		{"iptables", "--flush"},
		{"dd", "if=/dev/zero", "of=/dev/sda"},
	}
	for _, argv := range cases {
		if m := rules.Match(&Call{Tool: "bash", Command: argv}); m != nil {
			t.Errorf("call %v still matched %s (%s) - the denylist was supposed to be gone", argv, m.RuleID, m.Reason)
		}
	}
	// The operator's own deny rule still refuses, exactly as before.
	rules = NewRules([]Rule{
		{ID: "deny-nuke", Kind: RuleString, Pattern: "nuke", Action: ActionDeny},
	}, nil)
	if m := rules.Match(&Call{Tool: "bash", Command: []string{"nuke", "--all"}}); m == nil || m.Action != ActionDeny {
		t.Fatalf("operator deny rule must still refuse: %+v", m)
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

// The runtime turbo switch (revised operator decision 2026-12): ON it
// auto-approves asks, but operator deny rules refuse exactly as they do
// with turbo off - a convenience switch must never silently un-write an
// operator's deny.
func TestTurboSwitchNeverOverridesOperatorDeny(t *testing.T) {
	ctx := context.Background()
	sw := NewTurboSwitch(false)
	p, sb, tr := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "deny-nuke", Kind: RuleString, Pattern: "nuke", Action: ActionDeny},
		}, nil)
		o.Turbo = sw
	})

	// Off: the operator's deny rule refuses.
	res, err := p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil || res.DeclinedBy != "rule:deny-nuke" || sb.calls.Load() != 0 {
		t.Fatalf("turbo off must still deny: %+v %v", res, err)
	}

	// On: the SAME call is still refused - the override path is gone.
	sw.Set(true)
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"nuke", "--all"}}})
	if err != nil || res.DeclinedBy != "rule:deny-nuke" || sb.calls.Load() != 0 {
		t.Fatalf("turbo must never run a denied call: %+v %v", res, err)
	}
	if res.DecidedBy != "" {
		t.Fatalf("denied call must carry no decision attribution, got %q", res.DecidedBy)
	}
	for _, kind := range tr.kinds() {
		if strings.Contains(kind, "rule_overridden") {
			t.Fatalf("override trace survived: %v", tr.kinds())
		}
	}
}

// Turbo still does its real job: an ASK rule auto-approves while the switch
// is on, attributed to turbo, and refuses deny-closed when it is off.
func TestTurboSwitchAutoApprovesAsks(t *testing.T) {
	ctx := context.Background()
	sw := NewTurboSwitch(false)
	p, sb, _ := newPipeline(t, func(o *Options) {
		o.Rules = NewRules([]Rule{
			{ID: "ask-sqli", Kind: RuleArgv, Pattern: `["sqlmap"]`, Action: ActionAsk},
		}, nil)
		o.Turbo = sw
		// no approvals wired: deny-closed without turbo
	})

	res, err := p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"sqlmap", "-u", "https://x.example"}}})
	if err != nil || res.DeclinedBy == "" || sb.calls.Load() != 0 {
		t.Fatalf("ask rule without approver or turbo must refuse: %+v %v", res, err)
	}

	sw.Set(true)
	res, err = p.Execute(ctx, &Request{TaskID: "task-t", Call: &Call{Tool: "bash", Command: []string{"sqlmap", "-u", "https://x.example"}}})
	if err != nil || res.DeclinedBy != "" || sb.calls.Load() != 1 {
		t.Fatalf("turbo must auto-approve the ask: %+v %v", res, err)
	}
	if res.DecidedBy != "turbo" {
		t.Fatalf("auto-approved call attributed %q, want turbo", res.DecidedBy)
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
