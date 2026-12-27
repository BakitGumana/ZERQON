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
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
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
	traces, err := e.deps.Graph.Traces(ctx, in.TaskID, 200)
	if err != nil {
		return nil
	}
	// Traces are newest first: walk from the end to collect this intent's
	// tool lines oldest-first, keeping the newest checkpointMaxCalls.
	var calls []string
	for i := len(traces) - 1; i >= 0; i-- {
		tr := traces[i]
		if tr.IntentID != in.ID || tr.Kind != "tool" {
			continue
		}
		line := tr.Tool
		var payload struct {
			Summary string `json:"summary"`
		}
		if jerr := jsonUnmarshal(tr.Payload, &payload); jerr == nil && strings.TrimSpace(payload.Summary) != "" {
			line += " - " + firstLineOf(payload.Summary)
		}
		if len(line) > checkpointCallLen {
			line = line[:checkpointCallLen-1] + "…"
		}
		calls = append(calls, line)
		if len(calls) >= checkpointMaxCalls {
			break
		}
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
