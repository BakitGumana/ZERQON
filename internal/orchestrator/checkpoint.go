package orchestrator

// Auto-checkpoints for unfinished intents (Phase 3.4): when an
// intent ends WITHOUT a real finish - an error, a loop-guard pause, or its
// turn budget - the engine writes a checkpoint fact with the stop reason
// and the pass's last tool calls, so the next pass (or the debrief) can
// resume from evidence instead of re-discovering what the dead end already
// tried. Nothing is asked of a model, and the write is not imitable: the
// checkpoint is CreatedBy "engine" with the title contract below, while
// every worker fact goes through applyWrite, which hardcodes createdBy
// "worker" - a worker cannot forge the subtyping.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
)

// jsonUnmarshal is a thin alias so the trace-payload read stays one line.
func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }

// firstLineOf bounds a summary to its first line.
func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// Checkpoint bounds + contracts.
const (
	checkpointTitle    = "Checkpoint"
	checkpointMaxCalls = 5
	checkpointCallLen  = 160
	checkpointDepth    = 6 // rendered in the case file
	// checkpointSummary is runIntent's exhausted return; recognizing it
	// distinguishes a turn-cap stop from a real ActionFinish.
	checkpointExhausted = "max turns reached"
)

// recordHypothesis records the intent's declared claim as an open
// hypothesis-ledger entry (Phase 4.1). A refuted reference re-test creates
// a NEW open entry (the old refuted row stays as history); a fresh claim
// creates its own. Failures are logged, never fatal - the ledger is
// memory, not a gate.
func (e *Engine) recordHypothesis(ctx context.Context, in *core.Intent) {
	if in == nil || e.deps.Graph == nil {
		return
	}
	statement := strings.TrimSpace(in.Hypothesis)
	if statement == "" && strings.TrimSpace(in.HypothesisRef) != "" {
		// A re-opened claim: carry the old statement forward so the new
		// entry is self-describing.
		if h := e.hypothesisByID(ctx, in.TaskID, strings.TrimSpace(in.HypothesisRef)); h != nil {
			statement = h.Statement
		}
	}
	if statement == "" {
		return
	}
	if err := e.deps.Graph.AddHypothesis(ctx, &core.Hypothesis{
		TaskID: in.TaskID, IntentID: in.ID,
		Statement: statement, Status: core.HypothesisOpen,
	}); err != nil {
		log.Printf("orchestrator: record hypothesis task=%s intent=%s: %v", in.TaskID, in.ID, err)
	}
}

// settleHypothesis settles the intent's claim at completion (Phase 4.1):
// a completed pass WITHOUT a finding refutes it (tested, not proven - the
// falsification evidence is the pass summary); one WITH a finding supports
// it; an errored pass leaves it open (inconclusive - the test never ran).
func (e *Engine) settleHypothesis(ctx context.Context, in *core.Intent, state core.IntentState, summary string) {
	if in == nil || e.deps.Graph == nil {
		return
	}
	h := e.hypothesisByIntent(ctx, in.TaskID, in.ID)
	if h == nil || h.Status != core.HypothesisOpen {
		return // no claim, or already settled
	}
	switch {
	case state == core.IntentDone && findingsInSummary(summary) > 0:
		_ = e.deps.Graph.SetHypothesis(ctx, in.TaskID, h.ID, core.HypothesisSupported, summary)
	case state == core.IntentDone && in.Incomplete == "":
		_ = e.deps.Graph.SetHypothesis(ctx, in.TaskID, h.ID, core.HypothesisRefuted, summary)
	default:
		// Failed, paused or cut short: inconclusive. The claim stays open - a transport
		// error is not evidence about the target.
	}
}

// findingsInSummary reads the exploiter summary's findings=N prefix (0 when
// the summary does not carry one - module passes rarely declare
// hypotheses, and an unparseable summary settles as refuted only via the
// done-without-finding branch above).
func findingsInSummary(summary string) int {
	i := strings.Index(summary, "findings=")
	if i < 0 {
		return 0
	}
	n := 0
	for _, r := range summary[i+len("findings="):] {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// hypothesisByIntent finds the OPEN ledger entry an intent tests.
func (e *Engine) hypothesisByIntent(ctx context.Context, taskID, intentID string) *core.Hypothesis {
	hs, err := e.deps.Graph.Hypotheses(ctx, taskID)
	if err != nil {
		return nil
	}
	for i := range hs {
		if hs[i].IntentID == intentID && hs[i].Status == core.HypothesisOpen {
			return &hs[i]
		}
	}
	return nil
}

// hypothesisByID finds one ledger entry by id.
func (e *Engine) hypothesisByID(ctx context.Context, taskID, id string) *core.Hypothesis {
	hs, err := e.deps.Graph.Hypotheses(ctx, taskID)
	if err != nil {
		return nil
	}
	for i := range hs {
		if hs[i].ID == id {
			return &hs[i]
		}
	}
	return nil
}

// grantExtend queues the ONE bounded follow-up a delegated pass requested
// (Phase 5.3): the pass finished with a concrete next step, and the engine
// queues it as its own intent - journaled, frontier-seeded, planned like
// any other. The grant is judged by code: at most one extension per
// objective chain (an extended chain cannot extend again), so a model
// cannot chain extensions into an unbounded run. Failures are traced, the
// pass still completes normally.
func (e *Engine) grantExtend(ctx context.Context, in *core.Intent, owner, nextStep string) {
	nextStep = strings.TrimSpace(nextStep)
	if in == nil || nextStep == "" {
		return
	}
	e.mu.Lock()
	if e.extends == nil {
		e.extends = map[string]bool{}
	}
	base := retryBaseObjective(objectiveText(*in))
	if e.extends[base] {
		e.mu.Unlock()
		_ = e.appendTrace(ctx, in, 0, owner, "extend_denied", "", map[string]any{
			"reason": "this objective chain already used its one extension",
		})
		return
	}
	e.extends[base] = true
	e.mu.Unlock()

	clone := *in
	clone.ID = ""    // a fresh intent: addIntent assigns the id
	clone.State = "" // queued as pending
	clone.TokensUsed = 0
	clone.TurnsUsed = 0
	clone.ResultSummary = ""
	clone.CreatedAt = time.Time{}
	clone.StartedAt = time.Time{}
	clone.FinishedAt = time.Time{}
	clone.LeaseOwner = ""
	clone.LeaseUntil = time.Time{}
	clone.Blocked = false
	clone.ExtendOf = in.ID
	clone.Approach = nextStep
	clone.Objective = IntentObjective(kindOf(*in), fmt.Sprintf("%s (extend)", retryBaseObjective(objectiveText(*in))))
	view := &PlanView{Overview: &graph.Overview{Task: &core.Task{ID: in.TaskID}}}
	if err := e.addIntent(ctx, view, &clone); err != nil {
		_ = e.appendTrace(ctx, in, 0, owner, "extend_failed", "", map[string]any{"error": err.Error()})
		return
	}
	_ = e.appendTrace(ctx, in, 0, owner, "extend_granted", "", map[string]any{
		"next_step":     truncateStr(nextStep, 120),
		"extend_intent": clone.ID,
	})
}

// checkpointIntent writes the engine checkpoint for an intent that ended
// unfinished. Returns the fact id ("" when there was nothing to hand
// over - a pass that never ran a tool leaves no checkpoint).
//
// The write goes through RecordFact (a planner-waking graph write), so the
// checkpoint feeds the very next decision - the transcript-resume pairing
// without a transcript-resume mechanism.
func (e *Engine) checkpointIntent(ctx context.Context, in *core.Intent, state core.IntentState, summary string) string {
	if in == nil || e.deps.Graph == nil {
		return ""
	}
	switch {
	case state == core.IntentFailed:
		// An error or a loop-guard pause: unfinished.
	case in.Incomplete != "":
		// The pass was cut short: unfinished.
	case state == core.IntentDone && strings.Contains(summary, checkpointExhausted):
		// The turn cap fired mid-pass: unfinished.
	default:
		return "" // a real finish needs no handover
	}
	calls := e.lastIntentCalls(ctx, in)
	if len(calls) == 0 {
		return "" // nothing ran: nothing to resume from
	}
	// Supersede this intent's previous checkpoints: the newest one covers
	// both (a re-run dead end does not stack facts).
	e.supersedeCheckpoints(ctx, in)

	var b strings.Builder
	fmt.Fprintf(&b, "Stopped: %s.", summary)
	fmt.Fprintf(&b, "\nObjective: %s", truncateStr(objectiveText(*in), 120))
	if in.Approach != "" {
		fmt.Fprintf(&b, " (approach: %s)", truncateStr(in.Approach, 120))
	}
	fmt.Fprintf(&b, "\nTurns used: %d, tokens used: %d.", in.TurnsUsed, in.TokensUsed)
	b.WriteString("\nLast tool calls, oldest first:")
	for _, c := range calls {
		b.WriteString("\n- " + c)
	}
	b.WriteString("\nNext step: continue from the last calls without repeating what already ran.")
	node, err := e.deps.Graph.RecordFact(ctx, in.TaskID, in.ID, checkpointTitle, b.String(), "engine")
	if err != nil || node == nil {
		return ""
	}
	return node.ID
}

// lastIntentCalls reads the task's traces and returns this intent's last
// tool calls, oldest first, bounded: the tool name plus its summary line.
func (e *Engine) lastIntentCalls(ctx context.Context, in *core.Intent) []string {
	traces, err := e.toolTraces(ctx, in)
	if err != nil {
		return nil
	}
	// Traces are newest first: keep the newest checkpointMaxCalls and walk
	// them backwards, so the lines read oldest first.
	if len(traces) > checkpointMaxCalls {
		traces = traces[:checkpointMaxCalls]
	}
	var calls []string
	for i := len(traces) - 1; i >= 0; i-- {
		tr := traces[i]
		line := tr.Tool
		var payload struct {
			Summary string `json:"summary"`
			Call    string `json:"call"`
		}
		if jerr := jsonUnmarshal(tr.Payload, &payload); jerr == nil {
			if s := firstLineOf(orDefault(payload.Summary, payload.Call)); s != "" {
				line += " - " + s
			}
		}
		if len(line) > checkpointCallLen {
			line = line[:checkpointCallLen-1] + "…"
		}
		calls = append(calls, line)
	}
	return calls
}

// supersedeCheckpoints marks this intent's earlier engine checkpoints as
// superseded: the newest checkpoint tells the whole story.
func (e *Engine) supersedeCheckpoints(ctx context.Context, in *core.Intent) {
	edges, err := e.deps.Graph.Edges(ctx, in.TaskID)
	if err != nil {
		return
	}
	for _, ed := range edges {
		if ed.Src != in.ID || ed.Edge != core.EdgeYields {
			continue
		}
		nodes, nerr := e.deps.Graph.Nodes(ctx, in.TaskID)
		if nerr != nil {
			return
		}
		for _, n := range nodes {
			if n.ID != ed.Dst || n.Title != checkpointTitle || n.CreatedBy != "engine" {
				continue
			}
			if n.Status == "superseded" {
				continue
			}
			_ = e.deps.Graph.UpdateNodeStatus(ctx, in.TaskID, n.ID, "superseded")
		}
		return // edges are enough: the yields targets are the facts to check
	}
}

// checkpointView reads the task's live (non-superseded) checkpoints for the
// case file, newest first, bounded.
func (e *Engine) checkpointView(ctx context.Context) []core.ExplorationNode {
	if e.deps.Graph == nil || e.task == nil {
		return nil
	}
	nodes, err := e.deps.Graph.Nodes(ctx, e.task.ID)
	if err != nil {
		return nil
	}
	var out []core.ExplorationNode
	for i := len(nodes) - 1; i >= 0 && len(out) < checkpointDepth; i-- {
		n := nodes[i]
		if n.Kind == core.NodeFact && n.Title == checkpointTitle && n.CreatedBy == "engine" &&
			n.Status != "superseded" && strings.TrimSpace(n.Body) != "" {
			out = append(out, n)
		}
	}
	return out
}
