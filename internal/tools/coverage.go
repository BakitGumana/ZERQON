package tools

// The coverage tools (the model maintains the denominator, the chassis keeps
// it honest): record_coverage waives or declares method/auth-specific test
// state with cited evidence; list_untested_assets names the scope ground no
// cell has touched; add_task_scope EXPANDS the operator's scope gate - only
// through the approvals channel, never silently.
//
// All RiskRead: the risk axis grades TARGET impact. record_coverage and
// list_untested_assets are campaign bookkeeping; add_task_scope's control is
// the operator's approval inside the tool, not the risk grade.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/policy"
)

// recordCoverageTool is record_coverage: declare a cell untestable (waived
// through the chassis when the attempt ledger already has it) or record a
// tested declaration citing the work that backs it.
type recordCoverageTool struct{ kg *knowledge.Service }

func (t *recordCoverageTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *recordCoverageTool) Name() string { return "record_coverage" }
func (t *recordCoverageTool) Risk() Risk   { return RiskRead }
func (t *recordCoverageTool) Summary() string {
	return "Declare coverage state for a question (state=untestable waives the cell with your rationale; state=tested records a cited declaration). Coverage derived from real attempts stays chassis-owned."
}
func (t *recordCoverageTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "question":    {"type": "string", "description": "the testable question this covers, e.g. 'is /admin reachable without authentication'"},
    "method":      {"type": "string", "description": "optional method scoping (GET, POST...)"},
    "auth_context": {"type": "string", "description": "optional auth scoping (anonymous, user-a...)"},
    "state":       {"type": "string", "enum": ["tested", "untestable"], "description": "tested = you did the work and cite it; untestable = it cannot be tested (cite why)"},
    "rationale":   {"type": "string", "description": "why this state holds (required)"},
    "evidence_ids": {"type": "array", "items": {"type": "string"}, "description": "evidence backing the declaration (max 6)"}
  },
  "required": ["question", "state", "rationale"]
}`)
}

func (t *recordCoverageTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("record_coverage: not wired to a campaign knowledge graph")
	}
	var a struct {
		Question    string   `json:"question"`
		Method      string   `json:"method"`
		AuthContext string   `json:"auth_context"`
		State       string   `json:"state"`
		Rationale   string   `json:"rationale"`
		EvidenceIDs []string `json:"evidence_ids"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("record_coverage: %w", err)
	}
	question := strings.TrimSpace(a.Question)
	rationale := strings.TrimSpace(a.Rationale)
	if question == "" || rationale == "" {
		return nil, fmt.Errorf("record_coverage: question and rationale are required")
	}
	if len(a.EvidenceIDs) > 6 {
		return nil, fmt.Errorf("record_coverage: at most 6 evidence_ids")
	}
	snap, err := t.kg.Snapshot(ctx, env.TaskID)
	if err != nil {
		if err != knowledge.ErrNotFound {
			return nil, fmt.Errorf("record_coverage: %w", err)
		}
		// A fresh campaign has no state yet - nothing is waived or derived.
		snap = &knowledge.Snapshot{}
	}
	method := strings.TrimSpace(a.Method)
	auth := strings.TrimSpace(a.AuthContext)
	var cell *knowledge.CoverageCell
	for i := range snap.Coverage {
		c := &snap.Coverage[i]
		if c.Question == question &&
			(method == "" || c.Method == method) &&
			(auth == "" || c.AuthContext == auth) {
			cell = c
			break
		}
	}
	switch a.State {
	case "untestable":
		if cell == nil {
			return nil, fmt.Errorf("record_coverage: no attempt exists for %q yet - run it once (the chassis derives the cell), then waive it", question)
		}
		w, err := t.kg.WaiveCoverage(ctx, env.TaskID, knowledge.WaiveInput{
			CellID: cell.ID, By: "worker", Reason: rationale,
		})
		if err != nil {
			return nil, fmt.Errorf("record_coverage: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("coverage waived (%s): %s", w.ID, question), Output: []byte(w.ID)}, nil
	case "tested":
		summary := fmt.Sprintf("coverage declared tested: %s", question)
		if method != "" {
			summary += " [" + method
			if auth != "" {
				summary += "/" + auth
			}
			summary += "]"
		}
		summary += " - " + rationale
		ev, created, err := t.kg.RecordEvidence(ctx, env.TaskID, knowledge.EvidenceInput{
			Kind:       knowledge.EvidenceObserved,
			Source:     "worker",
			Summary:    summary,
			EntityIDs:  nil,
			Attributes: map[string]any{"coverage": "tested", "question": question, "method": method, "auth_context": auth, "intent_id": env.IntentID},
			FindingIDs: nil,
			AttemptID:  "",
		})
		if err != nil {
			return nil, fmt.Errorf("record_coverage: %w", err)
		}
		_ = a.EvidenceIDs // chassis links evidence by entity/finding refs; cited ids ride the rationale
		note := "declaration recorded"
		if cell != nil {
			note = fmt.Sprintf("declaration recorded (the attempt-derived cell %s %s stays chassis-owned)", cell.State, cell.ID)
		}
		if !created {
			note = "declaration already recorded (deduped)"
		}
		return &Result{Summary: note + ": " + ev.ID, Output: []byte(ev.ID)}, nil
	default:
		return nil, fmt.Errorf("record_coverage: state must be tested or untestable")
	}
}

// listUntestedAssetsTool is list_untested_assets: scope ground no coverage
// cell has ever targeted - the denominator the planner plans into.
type listUntestedAssetsTool struct{ kg *knowledge.Service }

func (t *listUntestedAssetsTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *listUntestedAssetsTool) Name() string { return "list_untested_assets" }
func (t *listUntestedAssetsTool) Risk() Risk   { return RiskRead }
func (t *listUntestedAssetsTool) Summary() string {
	return "List this campaign's assets and endpoints that no coverage cell has touched - the untested denominator."
}
func (t *listUntestedAssetsTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

func (t *listUntestedAssetsTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("list_untested_assets: not wired to a campaign knowledge graph")
	}
	snap, err := t.kg.Snapshot(ctx, env.TaskID)
	if err != nil {
		return nil, fmt.Errorf("list_untested_assets: %w", err)
	}
	touched := map[string]bool{}
	for _, c := range snap.Coverage {
		if c.SubjectID != "" {
			touched[c.SubjectID] = true
		}
	}
	var untested []string
	for _, e := range snap.Entities {
		if e.Kind != knowledge.EntityAsset && e.Kind != knowledge.EntityEndpoint {
			continue
		}
		if touched[e.ID] {
			continue
		}
		name := e.Name
		if name == "" {
			name = e.Key
		}
		untested = append(untested, fmt.Sprintf("%s %s (%s)", e.Kind, name, e.ID))
		if len(untested) >= 25 {
			break
		}
	}
	if len(untested) == 0 {
		return &Result{Summary: "no untested assets: every recorded asset/endpoint has a coverage cell", Output: []byte("(none)")}, nil
	}
	return &Result{
		Summary: fmt.Sprintf("%d asset(s)/endpoint(s) with no coverage cell", len(untested)),
		Output:  []byte(strings.Join(untested, "\n")),
	}, nil
}

// addTaskScopeTool is add_task_scope: the model may ASK to widen the scope
// gate; only the operator's approval widens it. No channel wired = refused.
type addTaskScopeTool struct{ scope *policy.ScopeGate }

func (t *addTaskScopeTool) SetScope(g *policy.ScopeGate) { t.scope = g }

func (t *addTaskScopeTool) Name() string { return "add_task_scope" }
func (t *addTaskScopeTool) Risk() Risk   { return RiskRead }
func (t *addTaskScopeTool) Summary() string {
	return "Ask the operator to widen this task's scope gate (hosts/CIDRs). Nothing is added without explicit approval - denied asks change nothing."
}
func (t *addTaskScopeTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "entries": {"type": "array", "items": {"type": "string"}, "description": "hosts, wildcard hosts or CIDRs to add (1-10)"},
    "reason":  {"type": "string", "description": "why the campaign needs this ground (shown to the operator)"}
  },
  "required": ["entries", "reason"]
}`)
}

func (t *addTaskScopeTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		Entries []string `json:"entries"`
		Reason  string   `json:"reason"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("add_task_scope: %w", err)
	}
	if len(a.Entries) == 0 || len(a.Entries) > 10 {
		return nil, fmt.Errorf("add_task_scope: 1-10 entries per call")
	}
	reason := strings.TrimSpace(a.Reason)
	if reason == "" {
		return nil, fmt.Errorf("add_task_scope: reason is required (the operator reads it)")
	}
	if t.scope == nil {
		return nil, fmt.Errorf("add_task_scope: no scope gate is wired to this campaign")
	}
	if t.scope.Sealed() {
		return nil, fmt.Errorf("add_task_scope: the scope is fixed by a signed scope file and cannot be widened during the campaign")
	}
	if env.Operator == nil {
		return nil, fmt.Errorf("add_task_scope: no operator channel wired - scope cannot be widened without an approval path")
	}
	clean := make([]string, 0, len(a.Entries))
	for _, e := range a.Entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		clean = append(clean, e)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("add_task_scope: no valid entries")
	}
	approved, who, err := env.Operator.Request(ctx, &policy.ApprovalRequest{
		TaskID: env.TaskID, IntentID: env.IntentID, Tool: t.Name(),
		Reason: fmt.Sprintf("widen task scope to [%s]: %s", strings.Join(clean, ", "), reason),
	})
	if err != nil {
		return nil, fmt.Errorf("add_task_scope: %w", err)
	}
	if !approved {
		return &Result{
			Summary: fmt.Sprintf("operator (%s) denied the scope expansion - the gate is unchanged", who),
			Output:  []byte("denied: " + strings.Join(clean, ", ")),
		}, nil
	}
	var added []string
	for _, e := range clean {
		if err := t.scope.Add(e); err != nil {
			added = append(added, e+" REFUSED: "+err.Error())
			continue
		}
		added = append(added, e)
	}
	return &Result{
		Summary: fmt.Sprintf("operator (%s) approved - scope now holds %d entries", who, len(t.scope.Entries())),
		Output:  []byte(strings.Join(added, "\n")),
	}, nil
}

// CoverageTools returns the coverage tools unwired.
func CoverageTools() []Tool {
	return []Tool{&recordCoverageTool{}, &listUntestedAssetsTool{}, &addTaskScopeTool{}}
}
