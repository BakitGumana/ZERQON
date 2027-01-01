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
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/mcp"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/remediation"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
)

// TraceAppender is the trace seam the wiring needs - *graph.Service and the
// in-memory test twin both satisfy it.
type TraceAppender interface {
	AddTrace(ctx context.Context, trace *core.Trace) error
}

// MutationRecorder is the durable mutation-ledger seam the wiring needs;
// *graph.Service implements it. Kept separate from TraceAppender so the sink
// falls back to the trace graph when no explicit recorder is injected.
type MutationRecorder interface {
	RecordMutation(ctx context.Context, m *core.MutationRecord) error
	MutationLeases(ctx context.Context, taskID string) ([]core.MutationLease, error)
	Task(ctx context.Context, id string) (*core.Task, error)
}

// GraphTraceSink routes policy decisions (tool_exec, tool_denied) into the
// campaign graph. Role is fixed to "policy" so the traces panel can separate
// gate decisions from planner/worker steps.
//
// It is also the single mutation-audit boundary (Phase 1.2): the pipeline
// marks executed write/destructive calls with risk + mutating on token
// tool_exec, and this sink records one durable mutation row with the bound
// evidence exchange and lease alongside a searchable "mutation" trace. A
// worker cannot skip it because the worker never writes the tracer.
type GraphTraceSink struct {
	G TraceAppender
	M MutationRecorder
}

// Append implements policy.TraceSink. Trace failures are logged, never
// returned: an audit write must not fail the tool call that produced it,
// but silently dropping it would make the trace panel lie about what the
// worker did.
func (s GraphTraceSink) Append(ctx context.Context, taskID, intentID, kind, tool string, payload map[string]any) {
	if s.G == nil && s.M == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{}`)
	}
	if s.G != nil {
		if err := s.G.AddTrace(ctx, &core.Trace{
			TaskID: taskID, IntentID: intentID,
			Role: "policy", Kind: kind, Tool: tool, Payload: raw,
		}); err != nil {
			log.Printf("orchestrator: persist policy trace kind=%s tool=%s task=%s intent=%s: %v",
				kind, tool, taskID, intentID, err)
		}
	}
	if kind != "tool_exec" || !payloadBool(payload, "mutating") {
		return
	}
	rec := s.M
	if rec == nil {
		if r, ok := s.G.(MutationRecorder); ok {
			rec = r
		}
	}
	if rec == nil {
		return
	}
	s.recordMutation(ctx, rec, taskID, intentID, tool, payload)
}

// recordMutation writes the durable ledger row and its searchable trace.
func (s GraphTraceSink) recordMutation(ctx context.Context, rec MutationRecorder, taskID, intentID, tool string, payload map[string]any) {
	mut := &core.MutationRecord{
		TaskID:      taskID,
		IntentID:    intentID,
		Host:        payloadString(payload, "host"),
		Tool:        tool,
		ArgvSummary: payloadString(payload, "argv_summary"),
		Risk:        payloadString(payload, "risk"),
		TrafficID:   payloadString(payload, "traffic_id"),
		CreatedAt:   time.Now().UTC(),
	}
	// The live per-host lease held by this intent identifies the lease and
	// supplies the host when the call itself was not URL-shaped (bash, etc.).
	if leases, err := rec.MutationLeases(ctx, taskID); err == nil {
		for _, l := range leases {
			if l.IntentID == intentID {
				mut.LeaseID = l.Host
				if mut.Host == "" {
					mut.Host = l.Host
				}
				break
			}
		}
	}
	if mut.Host == "" {
		if t, err := rec.Task(ctx, taskID); err == nil && t != nil {
			mut.Host = normalizeHost(t.Target)
		}
	}
	if err := rec.RecordMutation(ctx, mut); err != nil {
		log.Printf("orchestrator: persist mutation tool=%s task=%s intent=%s: %v",
			tool, taskID, intentID, err)
	}
	if s.G == nil {
		return
	}
	raw, err := json.Marshal(mut)
	if err != nil {
		raw = []byte(`{}`)
	}
	if err := s.G.AddTrace(ctx, &core.Trace{
		TaskID: taskID, IntentID: intentID,
		Role: "policy", Kind: "mutation", Tool: tool, Payload: raw,
	}); err != nil {
		log.Printf("orchestrator: persist mutation trace tool=%s task=%s intent=%s: %v",
			tool, taskID, intentID, err)
	}
}

func payloadBool(payload map[string]any, key string) bool {
	if payload == nil {
		return false
	}
	b, ok := payload[key].(bool)
	return ok && b
}

func payloadString(payload map[string]any, key string) string {
	if payload == nil {
		return ""
	}
	s, _ := payload[key].(string)
	return s
}

var _ policy.TraceSink = GraphTraceSink{}
var _ MutationRecorder = (*graph.Service)(nil)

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

// recordModelOutage traces that a model call started waiting for its
// provider, so a quiet campaign explains itself.
func recordModelOutage(g *graph.Service, taskID string, cause error, limit time.Duration) {
	log.Printf("orchestrator: task=%s model provider unavailable, retrying for up to %s: %s", taskID, limit, snippetOf(cause))
	payload, err := json.Marshal(map[string]any{
		"reason": snippetOf(cause), "give_up_after_seconds": int(limit.Seconds()),
	})
	if err != nil {
		return
	}
	if err := g.AddTrace(context.Background(), &core.Trace{
		TaskID: taskID, Role: "system", Kind: "model_unavailable", Payload: payload,
	}); err != nil {
		log.Printf("orchestrator: persist model outage task=%s: %v", taskID, err)
	}
}

// evidenceFindingSink adapts the evidence verifier to the tools'
// FindingSubmitter seam: scan-output ingest proposes findings through the
// same program-owned path as agent reports (fingerprint, dedup, verdict are
// computed here, never by the model).
type evidenceFindingSink struct {
	v      *evidence.Verifier
	taskID string
}

func (s evidenceFindingSink) SubmitFinding(ctx context.Context, c tools.FindingCandidate) (string, error) {
	severity := evidence.Severity(strings.TrimSpace(c.Severity))
	if severity == "" {
		severity = evidence.SevInfo
	}
	pass := passRunFrom(ctx)
	intentID := ""
	if pass != nil {
		intentID = pass.intentID
	}
	spec := &evidence.ReportSpec{
		TaskID: s.taskID, IntentID: intentID,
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
	// A finding stays credited to the intent that reported it first.
	pass.noteFinding(f.IntentID == intentID)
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
