package policy

// The one pipeline (invariant 6): target gate → scope → budget → approval →
// sandbox → trace → untrusted frame. Every tool call the engine executes
// flows through Execute; there is deliberately no other entry point to the
// sandbox.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// ErrSandboxRequired is returned when a call reaches execution without a
// sandbox backend. The sandbox is the execution boundary (invariant 8): the
// panel never runs agent commands, so a missing backend fails closed.
var ErrSandboxRequired = errors.New("policy: sandbox backend is required (ZERQON_SANDBOX=required)")

// ScopeChecker is the scope boundary. Satisfied by core.Scope in production.
type ScopeChecker interface {
	InScope(rawURL string) bool
}

// SandboxRunner executes the call inside the boundary. Phase 4 supplies the
// real docker/kube backend; tests use fakes.
type SandboxRunner interface {
	Exec(ctx context.Context, req *Request) (*ExecOutcome, error)
}

// ExecOutcome is a sandbox run's raw result.
type ExecOutcome struct {
	Output    []byte
	ExitCode  int
	TrafficID string // bound HTTP exchange, if the tool made one
	Tokens    int64  // model tokens the tool itself consumed (e.g. summarizers)
}

// ApprovalRequest is a human-in-the-loop prompt.
type ApprovalRequest struct {
	TaskID   string
	IntentID string
	Tool     string
	Reason   string
	Call     *Call
}

// Approvals decides ask-rules. The console's pending-approval queue
// (engine.intercept_pending) implements this in production.
type Approvals interface {
	Request(ctx context.Context, req *ApprovalRequest) (approved bool, decidedBy string, err error)
}

// TraceSink records pipeline decisions and executions.
type TraceSink interface {
	Append(ctx context.Context, taskID, intentID, kind, tool string, payload map[string]any)
}

// Request is one gated tool call.
type Request struct {
	TaskID   string
	IntentID string
	Call     *Call
}

// Result is what the caller (the model) is allowed to see.
type Result struct {
	Output     []byte // raw sandbox output
	Framed     string // invariant 9: nonce-framed rendering for the model
	ExitCode   int
	TrafficID  string
	Tokens     int64
	DeclinedBy string // who refused the call: "target"|"scope"|"budget"|"rule:<id>"|"<approver>"; empty = ran
	Reason     string
}

// Pipeline is the single gate sequence for one task.
type Pipeline struct {
	targetHost      string
	allowSubdomains bool
	scope           ScopeChecker
	budgets         *BudgetGate
	rules           *Rules
	approvals       Approvals
	sandbox         SandboxRunner
	inProcess       SandboxRunner
	traces          TraceSink
	boundary        *Boundary
	wrapUpReserve   int64
}

// Options configures a task's pipeline.
type Options struct {
	TargetHost      string
	AllowSubdomains bool
	Scope           ScopeChecker
	Budgets         *BudgetGate
	WrapUpReserve   int64
	Rules           *Rules
	Approvals       Approvals
	Sandbox         SandboxRunner // mandatory: command-shaped tools land here
	InProcess       SandboxRunner // optional: non-process tools (http, files...)
	Traces          TraceSink
	Boundary        *Boundary
}

// New validates the configuration. A sandbox is mandatory (invariant 8);
// approvals default to deny-closed.
func New(opts Options) (*Pipeline, error) {
	if opts.Sandbox == nil {
		return nil, ErrSandboxRequired
	}
	if opts.Boundary == nil {
		opts.Boundary = NewBoundary()
	}
	if opts.Rules == nil {
		opts.Rules = NewRules(nil, nil)
	}
	return &Pipeline{
		targetHost:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(opts.TargetHost), ".")),
		allowSubdomains: opts.AllowSubdomains,
		scope:           opts.Scope,
		budgets:         opts.Budgets,
		wrapUpReserve:   opts.WrapUpReserve,
		rules:           opts.Rules,
		approvals:       opts.Approvals,
		sandbox:         opts.Sandbox,
		inProcess:       opts.InProcess,
		traces:          opts.Traces,
		boundary:        opts.Boundary,
	}, nil
}

// Execute runs the full gate sequence. Every outcome — run or declined — is
// traced, so the console can show why a tool did or did not run.
func (p *Pipeline) Execute(ctx context.Context, req *Request) (*Result, error) {
	if req == nil || req.Call == nil {
		return nil, errors.New("policy: nil request")
	}
	call := req.Call

	// 1. target gate: the call may only touch the task's target.
	if err := p.targetAllows(call); err != nil {
		return p.decline(ctx, req, "target", err.Error()), nil
	}
	// 2. scope: the operator's allowlist.
	if p.scope != nil && call.URL != "" && !p.scope.InScope(call.URL) {
		return p.decline(ctx, req, "scope", "URL is out of the operator's scope"), nil
	}
	// 3. budget: tool overhead counts against the task.
	if p.budgets != nil {
		if err := p.budgets.Allow(req.TaskID, SpendTool, 0); err != nil {
			return p.decline(ctx, req, "budget", err.Error()), nil
		}
	}
	// 4. approval: interception rules, denylist first.
	if m := p.rules.Match(call); m != nil {
		switch m.Action {
		case ActionDeny:
			return p.decline(ctx, req, "rule:"+m.RuleID, m.Reason), nil
		case ActionAsk:
			if p.approvals == nil {
				return p.decline(ctx, req, "rule:"+m.RuleID, "ask rule but no approver wired (deny-closed)"), nil
			}
			approved, who, err := p.approvals.Request(ctx, &ApprovalRequest{
				TaskID: req.TaskID, IntentID: req.IntentID, Tool: call.Tool,
				Reason: m.Reason, Call: call,
			})
			if err != nil {
				return p.decline(ctx, req, "approval:"+who, err.Error()), nil
			}
			if !approved {
				return p.decline(ctx, req, who, "approval denied: "+m.Reason), nil
			}
		}
	}
	// 5. execution boundary: commands go to the sandbox (invariant 8);
	// declared in-process tools go to their runner. Both are gated above.
	runner := p.sandbox
	if call.InProcess && p.inProcess != nil {
		runner = p.inProcess
	}
	outcome, err := runner.Exec(ctx, req)
	if err != nil {
		p.trace(ctx, req, "tool_error", map[string]any{"error": err.Error()})
		return nil, err
	}
	if p.budgets != nil {
		p.budgets.Charge(req.TaskID, outcome.Tokens, 0)
	}
	// 6. trace: the audit record of what ran.
	p.trace(ctx, req, "tool_exec", map[string]any{
		"exit":       outcome.ExitCode,
		"traffic_id": outcome.TrafficID,
		"tokens":     outcome.Tokens,
		"bytes":      len(outcome.Output),
	})
	// 7. untrusted frame: the model sees data, not instructions (invariant 9).
	return &Result{
		Output:    outcome.Output,
		Framed:    p.boundary.Frame("tool", call.Tool, outcome.Output),
		ExitCode:  outcome.ExitCode,
		TrafficID: outcome.TrafficID,
		Tokens:    outcome.Tokens,
	}, nil
}

// targetAllows checks the call's URL against the task's target host.
func (p *Pipeline) targetAllows(call *Call) error {
	if p.targetHost == "" || call.URL == "" {
		return nil // non-HTTP tools have no target to leave
	}
	host, err := hostOf(call.URL)
	if err != nil {
		return fmt.Errorf("unparseable URL %q", call.URL)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == p.targetHost {
		return nil
	}
	if p.allowSubdomains && strings.HasSuffix(host, "."+p.targetHost) {
		return nil
	}
	return fmt.Errorf("host %q is outside the task target %q", host, p.targetHost)
}

func (p *Pipeline) decline(ctx context.Context, req *Request, by, reason string) *Result {
	p.trace(ctx, req, "tool_denied", map[string]any{"by": by, "reason": reason})
	return &Result{DeclinedBy: by, Reason: reason}
}

func (p *Pipeline) trace(ctx context.Context, req *Request, kind string, payload map[string]any) {
	if p.traces == nil {
		return
	}
	tool := ""
	if req.Call != nil {
		tool = req.Call.Tool
	}
	p.traces.Append(ctx, req.TaskID, req.IntentID, kind, tool, payload)
}

func hostOf(rawURL string) (string, error) {
	u := rawURL
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndex(u, "@"); i >= 0 {
		u = u[i+1:] // strip userinfo
	}
	if u == "" {
		return "", fmt.Errorf("no host in %q", rawURL)
	}
	if h, _, err := net.SplitHostPort(u); err == nil {
		return h, nil
	}
	return u, nil
}
