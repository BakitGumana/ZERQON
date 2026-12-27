package orchestrator

// Governance wiring (gap-closure A1): BuildRuntime used to hand policy.New
// only a sandbox and an in-process runner, so the v2 pipeline ran with an
// empty rule set, no budget gate, no audit sink and no approver - the
// sandbox and the untrusted frame were the only gates left.
//
// This file supplies the four missing seams from what the caller already
// owns: the console's interception rows become policy.Rules, the console's
// approval queue becomes policy.Approvals, campaign tokens become a
// policy.BudgetGate, and every pipeline decision lands in the same
// engine.traces feed the console renders.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/mcp"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// TraceAppender is the trace seam the wiring needs - *graph.Service and the
// in-memory test twin both satisfy it.
type TraceAppender interface {
	AddTrace(ctx context.Context, trace *core.Trace) error
}

// GraphTraceSink routes policy decisions (tool_exec, tool_denied) into the
// campaign graph. Role is fixed to "policy" so the traces panel can separate
// gate decisions from planner/worker steps.
type GraphTraceSink struct {
	G TraceAppender
}

// Append implements policy.TraceSink. Trace failures are logged, never
// returned: an audit write must not fail the tool call that produced it,
// but silently dropping it would make the trace panel lie about what the
// worker did.
func (s GraphTraceSink) Append(ctx context.Context, taskID, intentID, kind, tool string, payload map[string]any) {
	if s.G == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{}`)
	}
	if err := s.G.AddTrace(ctx, &core.Trace{
		TaskID: taskID, IntentID: intentID,
		Role: "policy", Kind: kind, Tool: tool, Payload: raw,
	}); err != nil {
		log.Printf("orchestrator: persist policy trace kind=%s tool=%s task=%s intent=%s: %v",
			kind, tool, taskID, intentID, err)
	}
}

var _ policy.TraceSink = GraphTraceSink{}

// RulesFromIntercept converts the console's enabled rule rows into the
// pipeline evaluator. The code-owned hard denylist is retired (operator
// decision): nothing is refused unconditionally anymore - the asklist and
// the operator's own rules are the remaining walls.
//
// A storage failure is returned, not swallowed - running a campaign without
// the operator's deny rules would be a silent posture downgrade.
//
// The code-owned asklist rides AFTER the operator's rows (first match wins):
// state-changing binaries (sqlmap, dalfox, the heavy tier) wait for approval
// (or turbo's attributed auto-accept) in campaigns too, the same defaults
// the chat tier carries. Nothing is invented for the operator's own rules -
// their allow/deny decisions still outrank the defaults.
func RulesFromIntercept(ctx context.Context, st storage.InterceptStore) (*policy.Rules, error) {
	var rules []policy.Rule
	if st != nil {
		rows, err := st.ListRules(ctx)
		if err != nil {
			return nil, fmt.Errorf("orchestrator: load interception rules: %w", err)
		}
		rules = make([]policy.Rule, 0, len(rows)+8)
		for _, r := range rows {
			if !r.Enabled {
				continue
			}
			rules = append(rules, policy.Rule{
				ID:      r.ID,
				Kind:    policy.RuleKind(r.Kind),
				Pattern: r.Pattern,
				Action:  policy.RuleAction(r.Action),
			})
		}
	}
	rules = append(rules, policy.DefaultAsklist()...)
	return policy.NewRules(rules, nil), nil
}

// BudgetsFor seeds the pipeline's budget gate from the campaign config, so
// tool spend counts against the same task budget the engine enforces.
func BudgetsFor(taskID string, cfg Config) *policy.BudgetGate {
	b := policy.NewBudgetGate()
	b.Set(taskID, cfg.TaskBudget, int64(cfg.TaskTurns), cfg.WrapUpReserve)
	return b
}

// campaignWarnings surfaces posture downgrades (e.g. the egress sidecar
// being unavailable) as graph traces: a silently degraded run is not a
// warning, it's a bug in the visibility.
type campaignWarnings struct {
	graph  *graph.Service
	taskID string
}

func (w *campaignWarnings) warn(msg string) {
	if w == nil || w.graph == nil {
		return
	}
	payload, err := json.Marshal(map[string]string{"detail": msg})
	if err != nil {
		payload = []byte(`{}`)
	}
	if err := w.graph.AddTrace(context.Background(), &core.Trace{
		TaskID: w.taskID, Role: "system", Kind: "posture_warning", Payload: payload,
	}); err != nil {
		log.Printf("orchestrator: persist posture warning task=%s: %v", w.taskID, err)
	}
}

// evidenceFindingSink adapts the evidence verifier to the tools'
// FindingSubmitter seam: scan-output ingest proposes findings through the
// same program-owned path as agent reports (fingerprint, dedup, verdict are
// computed here, never by the model).
type evidenceFindingSink struct {
	v        *evidence.Verifier
	taskID   string
	intentID string
}

func (s evidenceFindingSink) SubmitFinding(ctx context.Context, c tools.FindingCandidate) (string, error) {
	severity := evidence.Severity(strings.TrimSpace(c.Severity))
	if severity == "" {
		severity = evidence.SevInfo
	}
	spec := &evidence.ReportSpec{
		TaskID: s.taskID, IntentID: s.intentID,
		Module: firstNonEmptyStr(c.Module, "v2-worker"), Title: c.Title,
		Severity: severity, Detail: c.Detail, URL: c.URL,
	}
	// Tool-authored fix (the detecting module's own text): labeled "tool".
	// Empty falls back to the catalog at verification time.
	if strings.TrimSpace(c.Remediation) != "" {
		spec.Remediation, spec.RemediationSource = c.Remediation, remediation.SourceTool
	}
	f, _, err := s.v.Report(ctx, spec)
	if err != nil || f == nil {
		return "", err
	}
	return f.ID, nil
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// mcpAttach attaches configured remote MCP servers to the task's tool
// registry. Config failures and per-server failures degrade to warnings -
// the campaign runs with the tools it has, and the operator sees why.
func mcpAttach(ctx context.Context, reg *tools.Registry, warn func(string)) {
	cfgs, err := mcp.LoadConfig()
	if err != nil || len(cfgs) == 0 {
		return // no MCP configured: nothing to do
	}
	n, names, err := mcp.Attach(ctx, reg, cfgs)
	if err != nil {
		if warn != nil {
			warn("mcp: partial attach (" + strings.Join(names, ", ") + "): " + err.Error())
		}
		return
	}
	if n > 0 && warn != nil {
		warn(fmt.Sprintf("mcp: %d remote tool(s) attached: %s", n, strings.Join(names, ", ")))
	}
}
