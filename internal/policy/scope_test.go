package policy

// The OPT-IN scope gate: off = the posture the operator chose (no asks);
// on = out-of-scope targets ask through the same approvals queue, no
// approver = deny closed, and extraction catches hosts embedded inside
// shell strings where an argv-only gate would be decorative.

import (
	"context"
	"strings"
	"testing"
)

func TestScopeMatching(t *testing.T) {
	g := NewScopeGate(true, []string{"example.com", "*.api.test", "10.0.0.0/24", "203.0.113.5"})
	cases := map[string]bool{
		"example.com":     true,
		"EXAMPLE.com:443": true,
		"sub.api.test":    true,
		"api.test":        true,
		"10.0.0.77":       true,
		"203.0.113.5":     true,
		"evil.com":        false,
		"notexample.com":  false,
		"10.0.1.1":        false,
		"203.0.113.6":     false,
	}
	for host, want := range cases {
		if got := g.InScope(host); got != want {
			t.Errorf("InScope(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestScopeExtraction(t *testing.T) {
	cases := []struct {
		name string
		call *Call
		want []string
	}{
		{"url field", &Call{Tool: "http", URL: "https://Target.Example/a?b=1"}, []string{"target.example"}},
		{"embedded in shell string", &Call{Tool: "bash", Command: []string{"bash", "-c",
			"curl -s https://out.example/x | grep -i https://inside.example/y"}}, []string{"out.example", "inside.example"}},
		{"nmap-style trailing host", &Call{Tool: "bash", Command: []string{"nmap", "-sT", "-Pn", "10.0.0.5"}}, []string{"10.0.0.5"}},
		{"no network intent", &Call{Tool: "files", Command: []string{"grep", "-r", "token", "/task"}}, nil},
	}
	for _, tc := range cases {
		got := ScopeTargets(tc.call)
		if len(got) != len(tc.want) {
			t.Errorf("%s: targets = %v, want %v", tc.name, got, tc.want)
			continue
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("%s: targets = %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}

// fakeScopeApprovals records asks and answers on script.
type scopeApprovals struct {
	approve bool
	asks    []string
}

func (f *scopeApprovals) Request(_ context.Context, req *ApprovalRequest) (bool, string, error) {
	f.asks = append(f.asks, req.Reason)
	return f.approve, "operator", nil
}

// newPipelineForScope wires a pipeline whose only gate beyond the scope is
// the sandbox (fake), so scope outcomes are the variable under test.
func newPipelineForScope(t *testing.T, g *ScopeGate, ap Approvals) *Pipeline {
	t.Helper()
	p, err := New(Options{
		Sandbox:   &scopeSandbox{},
		InProcess: &scopeSandbox{},
		Approvals: ap,
		Scope:     g,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type scopeSandbox struct{}

func (scopeSandbox) Exec(_ context.Context, req *Request) (*ExecOutcome, error) {
	return &ExecOutcome{Output: []byte("ok"), ExitCode: 0}, nil
}

func TestScopeGateAsksForOutOfScopeAndAllowsInScope(t *testing.T) {
	g := NewScopeGate(true, []string{"in.example"})
	ap := &scopeApprovals{approve: true}
	p := newPipelineForScope(t, g, ap)

	// In scope: runs, no ask.
	res, err := p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://in.example/x"}})
	if err != nil || res.DeclinedBy != "" || len(ap.asks) != 0 {
		t.Fatalf("in-scope call must run without asking: %+v %v asks=%v", res, err, ap.asks)
	}
	// Out of scope: asks; approval lets it run, attributed to the approver.
	res, err = p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "" {
		t.Fatalf("approved scope ask must run: %+v %v", res, err)
	}
	if res.DecidedBy != "operator" || len(ap.asks) != 1 || !strings.Contains(ap.asks[0], "out.example") {
		t.Fatalf("scope ask not attributed: %+v asks=%v", res.DecidedBy, ap.asks)
	}
	// Adding the host stops the asks.
	if err := g.Add("out.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}}); err != nil || len(ap.asks) != 1 {
		t.Fatalf("scoped host must not ask again: %v asks=%v", err, ap.asks)
	}
}

func TestScopeGateDeniesWhenRefusedOrUnwired(t *testing.T) {
	g := NewScopeGate(true, []string{"in.example"})
	ap := &scopeApprovals{approve: false}
	p := newPipelineForScope(t, g, ap)
	res, err := p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "scope" || !strings.Contains(res.Reason, "out.example") {
		t.Fatalf("refused scope ask must decline by scope: %+v %v", res, err)
	}

	// No approver wired: deny closed.
	p2 := newPipelineForScope(t, g, nil)
	res, err = p2.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "scope" || !strings.Contains(res.Reason, "deny-closed") {
		t.Fatalf("unwired approver must deny closed: %+v %v", res, err)
	}
}

func TestScopeGateOffIsInvisible(t *testing.T) {
	g := NewScopeGate(false, []string{"in.example"})
	ap := &scopeApprovals{approve: false} // would refuse everything if asked
	p := newPipelineForScope(t, g, ap)
	res, err := p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "" {
		t.Fatalf("disabled gate must not change the posture: %+v %v", res, err)
	}
	// Enable at runtime (the operator flips it mid-run).
	g.Enable(true)
	res, err = p.Execute(context.Background(), &Request{TaskID: "t",
		Call: &Call{Tool: "http", URL: "https://out.example/x"}})
	if err != nil || res.DeclinedBy != "scope" {
		t.Fatalf("enabled gate must ask: %+v %v", res, err)
	}
}

func TestScopeAddValidates(t *testing.T) {
	g := NewScopeGate(true, nil)
	if err := g.Add(""); err == nil {
		t.Fatal("empty entry must fail")
	}
	if err := g.Add("999.1.1.1/99"); err == nil {
		t.Fatal("bad CIDR must fail")
	}
	if err := g.Add("not a host"); err == nil {
		t.Fatal("junk host must fail")
	}
	if err := g.Add("*.example.com"); err != nil {
		t.Fatalf("wildcard: %v", err)
	}
	if err := g.Add("*.example.com"); err != nil {
		t.Fatalf("duplicate must be idempotent: %v", err)
	}
}

// A signed scope is final: no approver, not even one that approves
// everything, gets a call past it, and it cannot be edited or switched off.
func TestSealedScopeNeverAsks(t *testing.T) {
	g := NewSealedScopeGate([]string{"app.test"})
	g.Enable(false)
	if err := g.Add("extra.test"); err == nil || !g.Enabled() || len(g.Entries()) != 1 {
		t.Fatalf("sealed gate changed: add=%v enabled=%t entries=%v", err, g.Enabled(), g.Entries())
	}
	ap := &scopeApprovals{approve: true}
	p := newPipelineForScope(t, g, ap)
	for url, by := range map[string]string{"https://extra.test/x": "scope", "https://app.test/x": ""} {
		res, err := p.Execute(context.Background(), &Request{TaskID: "t", Call: &Call{Tool: "http", URL: url}})
		if err != nil || res.DeclinedBy != by || len(ap.asks) != 0 {
			t.Errorf("%s: %+v %v asks=%v, want declined by %q without asking", url, res, err, ap.asks, by)
		}
	}
}
