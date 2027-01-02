package policy

// The one pipeline (invariant 6): budget → interception rules (denylist
// first) → scope gate (opt-in) → approval → sandbox → trace → untrusted frame. Every tool call the engine executes flows through
// Execute; there is deliberately no other entry point to the sandbox.
//
// Operator decision (2026-12): the target and scope gates were REMOVED by
// request - the exploiter tier runs without host restrictions. Governance
// A2 restored enforced egress differently: workers ride a task-internal
// docker network whose only exit is the allowlisted, never-listed,
// DNS-pinning, audited proxy sidecar (see sandbox.PolicyRunner.EnforceEgress).
// What still gates every call: budget, interception rules + approvals
// (deny-closed), the sandbox boundary, the audit trace, and the untrusted
// frame. Git history (this comment's parent) holds the removed gates if
// posture changes back.

import (
	"context"
	"errors"
	"net/url"
	"strings"
)

// ErrSandboxRequired is returned when a call reaches execution without a
// sandbox backend. The sandbox is the execution boundary (invariant 8): the
// panel never runs agent commands, so a missing backend fails closed.
var ErrSandboxRequired = errors.New("policy: sandbox backend is required (ZERQON_SANDBOX=required)")

// SandboxRunner executes the call inside the boundary. Phase 4 supplies the
// real docker/kube backend; tests use fakes.
type SandboxRunner interface {
	Exec(ctx context.Context, req *Request) (*ExecOutcome, error)
}

// ExecOutcome is a sandbox run's raw result.
type ExecOutcome struct {
	Output    []byte
	Summary   string // the tool's one-line summary (redirects, bytes, …)
	ExitCode  int
	Status    int    // HTTP status when the tool made a request (0 otherwise)
	TrafficID string // bound HTTP exchange, if the tool made one
	Tokens    int64  // model tokens the tool itself consumed (e.g. summarizers)
	// TimingBytes is how much of Output is measured durations.
	TimingBytes int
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

// ToolRisk resolves a tool's declared risk grade ("read", "network", "write",
// "destructive"). Wired from the tool registry at the pipeline, so callers
// cannot under-report a state-changing call by omitting a flag.
type ToolRisk func(tool string) string

// IsMutatingRisk reports whether a risk grade changes target state and must
// therefore land in the mutation audit log. Read/network probes do not.
func IsMutatingRisk(risk string) bool {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "write", "destructive":
		return true
	}
	return false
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
	Summary    string // the tool's one-line summary
	Framed     string // invariant 9: nonce-framed rendering for the model
	ExitCode   int
	Status     int // HTTP status when the tool made a request (loop-owned diagnostics)
	TrafficID  string
	Tokens     int64
	DeclinedBy string // who refused the call: "target"|"scope"|"budget"|"rule:<id>"|"<approver>"; empty = ran
	// DecidedBy attributes an allowed call: "" when no rule matched,
	// "rule:<id>" for an explicit allow rule, otherwise the approver's
	// attribution ("operator"|"turbo"|…). Every outcome is attributable.
	DecidedBy string
	Reason    string
}

// Pipeline is the single gate sequence for one task.
type Pipeline struct {
	budgets       *BudgetGate
	rules         *Rules
	approvals     Approvals
	sandbox       SandboxRunner
	inProcess     SandboxRunner
	traces        TraceSink
	boundary      *Boundary
	toolRisk      ToolRisk
	wrapUpReserve int64
	// turbo is the live per-task switch (nil = always off). Under turbo an
	// ask is auto-approved; deny rules refuse.
	turbo *TurboSwitch
	// scope is the OPT-IN target gate (nil = off): out-of-scope targets
	// ask through the same approvals queue as any ask rule.
	scope *ScopeGate
}

// Options configures a task's pipeline.
type Options struct {
	Budgets       *BudgetGate
	WrapUpReserve int64
	Rules         *Rules
	Approvals     Approvals
	Sandbox       SandboxRunner // mandatory: command-shaped tools land here
	InProcess     SandboxRunner // optional: non-process tools (http, files...)
	Traces        TraceSink
	ToolRisk      ToolRisk // optional: declared risk grade per tool name
	Boundary      *Boundary
	Turbo         *TurboSwitch // optional; nil = turbo off for this task
	Scope         *ScopeGate   // optional; nil = no target gate (the default posture)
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
		budgets:       opts.Budgets,
		wrapUpReserve: opts.WrapUpReserve,
		rules:         opts.Rules,
		approvals:     opts.Approvals,
		sandbox:       opts.Sandbox,
		inProcess:     opts.InProcess,
		traces:        opts.Traces,
		toolRisk:      opts.ToolRisk,
		boundary:      opts.Boundary,
		turbo:         opts.Turbo,
		scope:         opts.Scope,
	}, nil
}

// Boundary exposes the pipeline's shared untrusted boundary. The exploiter
// passes and the LLM planner frame THEIR prompts' target-derived text with
// the SAME boundary (one nonce space, one env switch) instead of minting
// per-call copies - a fresh boundary per call would still honor the env, but
// it loses the shared audit trail and invites drift.
func (p *Pipeline) Boundary() *Boundary { return p.boundary }

// SetTurbo flips the task's turbo switch at runtime.
func (p *Pipeline) SetTurbo(on bool) {
	if p.turbo == nil {
		p.turbo = NewTurboSwitch(on)
		return
	}
	p.turbo.Set(on)
}

// Turbo reports the current switch state.
func (p *Pipeline) Turbo() bool { return p.turbo.On() }

// Execute runs the full gate sequence. Every outcome - run or declined - is
// traced, so the console can show why a tool did or did not run.
func (p *Pipeline) Execute(ctx context.Context, req *Request) (*Result, error) {
	if req == nil || req.Call == nil {
		return nil, errors.New("policy: nil request")
	}
	call := req.Call

	// 1. budget: tool overhead counts against the task.
	if p.budgets != nil {
		if err := p.budgets.Allow(req.TaskID, SpendTool, 0); err != nil {
			return p.decline(ctx, req, "budget", err.Error()), nil
		}
	}
	// 2. interception rules, denylist first. A deny settles the call before
	// anyone is asked about it: prompting the operator to approve a target
	// for a call a rule refuses anyway is noise. Turbo never overrides a deny.
	match := p.rules.Match(call)
	if match != nil && match.Action == ActionDeny {
		return p.decline(ctx, req, "rule:"+match.RuleID, match.Reason), nil
	}
	// 3. scope (OPT-IN target gate): out-of-scope targets ask through
	// the same approvals queue as any ask rule; no approver wired = deny
	// closed. Turbo does NOT auto-approve a scope ask - the operator who
	// enabled the scope named hosts for a reason, and the convenience
	// switch must not un-name them.
	decidedBy := ""
	if p.scope != nil && p.scope.Enabled() {
		if out := p.scope.OutOfScope(ScopeTargets(call)); len(out) > 0 {
			reason := "targets outside the approved scope: " + strings.Join(out, ", ")
			if p.scope.Sealed() {
				return p.decline(ctx, req, "scope", reason+" (fixed by the signed scope file)"), nil
			}
			if p.approvals == nil {
				return p.decline(ctx, req, "scope", reason+" (no approver wired, deny-closed)"), nil
			}
			approved, who, err := p.approvals.Request(ctx, &ApprovalRequest{
				TaskID: req.TaskID, IntentID: req.IntentID, Tool: call.Tool,
				Reason: reason, Call: call,
			})
			if err != nil {
				return p.decline(ctx, req, "scope:"+who, err.Error()), nil
			}
			if !approved {
				return p.decline(ctx, req, "scope", reason), nil
			}
			decidedBy = who
		}
	}
	// 4. approval: an ask rule waits for the operator. Turbo (when the switch
	// is on) auto-approves asks, attributed.
	if m := match; m != nil {
		turbo := p.turbo.On()
		switch m.Action {
		case ActionAllow:
			decidedBy = "rule:" + m.RuleID
		case ActionAsk:
			if turbo {
				decidedBy = "turbo"
				break
			}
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
			decidedBy = who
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
	// 6. trace: the audit record of what ran. Risk is resolved from the
	// registry here (not supplied by the caller) so mutating calls always
	// carry the flags the trace sink needs to record the mutation ledger.
	payload := map[string]any{
		"exit":       outcome.ExitCode,
		"traffic_id": outcome.TrafficID,
		"tokens":     outcome.Tokens,
		"bytes":      len(outcome.Output) - outcome.TimingBytes,
		"status":     outcome.Status,
		"call":       summarizeCall(call),
		"decided_by": decidedBy,
	}
	if p.toolRisk != nil {
		if risk := strings.ToLower(strings.TrimSpace(p.toolRisk(call.Tool))); risk != "" {
			payload["risk"] = risk
			if IsMutatingRisk(risk) {
				payload["mutating"] = true
				payload["argv_summary"] = summarizeCall(call)
				if host := hostFromCall(call); host != "" {
					payload["host"] = host
				}
			}
		}
	}
	p.trace(ctx, req, "tool_exec", payload)
	// 7. untrusted frame: the model sees data, not instructions (invariant 9).
	return &Result{
		Output:    outcome.Output,
		Summary:   outcome.Summary,
		Framed:    p.boundary.Frame("tool", call.Tool, outcome.Output),
		ExitCode:  outcome.ExitCode,
		Status:    outcome.Status,
		TrafficID: outcome.TrafficID,
		Tokens:    outcome.Tokens,
		DecidedBy: decidedBy,
	}, nil
}

func (p *Pipeline) decline(ctx context.Context, req *Request, by, reason string) *Result {
	p.trace(ctx, req, "tool_denied", map[string]any{"by": by, "reason": reason})
	return &Result{DeclinedBy: by, Reason: reason}
}

// summarizeCall bounds the rendered call for the trace and mutation ledger. It is
// derived by code from the structured call, never from model prose.
func summarizeCall(call *Call) string {
	if call == nil {
		return ""
	}
	s := strings.Join(strings.Fields(call.Render()), " ")
	if len(s) > 300 {
		return s[:297] + "…"
	}
	return s
}

// hostFromCall extracts a hostname from a URL-shaped call, if present.
func hostFromCall(call *Call) string {
	if call == nil || strings.TrimSpace(call.URL) == "" {
		return ""
	}
	raw := strings.TrimSpace(call.URL)
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	if h == "" {
		h = u.Host
	}
	return strings.ToLower(strings.Trim(h, "[]"))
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
