package orchestrator

// execution_view.go: the LIVE EXECUTION read model (Phase 2C). The planner
// sees the claimed passes as they run - owner, elapsed, lease, spend, last
// step and last tool - so its steer_work / kill_work decisions reference
// real in-flight work instead of guessing from the journal.
//
// Everything here is composed from recorded data (queue lease state, the
// knowledge attempt correlation, graph traces). Nothing is fabricated:
// fields with no recorded value are omitted, and "stalled" is never judged
// by code - the view reports ages and lets the model decide.

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// LivePass is one claimed pass as it is running. The rendered section
// carries the intent id handle the planner can echo back in
// steer_work / kill_work (the engine resolves the 8-char prefix).
type LivePass struct {
	IntentID   string
	AttemptID  string
	Kind       string
	Objective  string
	Goal       string
	State      core.IntentState
	Owner      string
	QueuedAt   time.Time
	StartedAt  time.Time
	Elapsed    time.Duration
	LeaseUntil time.Time
	LeaseLeft  time.Duration
	TurnsUsed  int
	MaxTurns   int
	TokensUsed int64
	Budget     int64
	// LastStep / LastTool / LastKind / LastActivity come from the newest
	// recorded trace of the pass; zero values mean no trace yet.
	LastStep     int
	LastTool     string
	LastKind     string
	LastActivity time.Time
	// LastError is the newest error-kind trace text, bounded.
	LastError string
	// MutationHost is set when the pass holds a per-host mutation lease.
	MutationHost string
}

// liveTraceDepth bounds how many recent traces are scanned to attribute
// last-step/last-tool state per claimed pass. Traces are newest-first.
const liveTraceDepth = 400

// livePassLimit bounds the rendered LIVE EXECUTION section.
const livePassLimit = 8

// livePasses composes the in-flight passes for the planner view. Nil when
// nothing is claimed. Only recorded state appears: the queue's lease
// fields, the engine's intent->attempt correlation, and the newest
// traces.
func (e *Engine) livePasses(ctx context.Context, view *PlanView) []LivePass {
	var claimed []core.Intent
	for _, in := range view.Intents {
		if in.State == core.IntentClaimed {
			claimed = append(claimed, in)
		}
	}
	if len(claimed) == 0 {
		return nil
	}
	if len(claimed) > livePassLimit {
		claimed = claimed[:livePassLimit]
	}

	// Newest traces per claimed intent: last step, last tool, last error.
	lastByIntent := map[string]core.Trace{}
	lastErrByIntent := map[string]core.Trace{}
	if traces, terr := e.deps.Graph.Traces(ctx, e.task.ID, liveTraceDepth); terr == nil {
		for _, t := range traces {
			if t.IntentID == "" {
				continue
			}
			if cur, ok := lastByIntent[t.IntentID]; !ok || t.CreatedAt.After(cur.CreatedAt) {
				lastByIntent[t.IntentID] = t
			}
			if t.Kind == "error" {
				if cur, ok := lastErrByIntent[t.IntentID]; !ok || t.CreatedAt.After(cur.CreatedAt) {
					lastErrByIntent[t.IntentID] = t
				}
			}
		}
	}

	e.mu.Lock()
	attemptByIntent := maps.Clone(e.attemptByIntent) // workers write to it
	e.mu.Unlock()

	goalTitle := make(map[string]string, len(planGoals(view)))
	for _, g := range planGoals(view) {
		goalTitle[g.ID] = g.Title
	}
	mutHost := make(map[string]string, len(view.MutationLeases))
	for _, l := range view.MutationLeases {
		mutHost[l.IntentID] = l.Host
	}

	now := time.Now().UTC()
	out := make([]LivePass, 0, len(claimed))
	for _, in := range claimed {
		p := LivePass{
			IntentID:   in.ID,
			Kind:       kindOf(in),
			Objective:  objectiveText(in),
			Goal:       goalTitle[in.GoalID],
			State:      in.State,
			Owner:      in.LeaseOwner,
			QueuedAt:   in.CreatedAt,
			StartedAt:  in.StartedAt,
			TurnsUsed:  in.TurnsUsed,
			MaxTurns:   in.MaxTurns,
			TokensUsed: in.TokensUsed,
			Budget:     in.BudgetTokens,
		}
		if in.Mutation {
			p.MutationHost = orDefault(in.Host, mutHost[in.ID])
		}
		if aid, ok := attemptByIntent[in.ID]; ok {
			p.AttemptID = aid
		}
		if !in.StartedAt.IsZero() {
			if d := now.Sub(in.StartedAt); d > 0 {
				p.Elapsed = d.Round(time.Second)
			}
		}
		if !in.LeaseUntil.IsZero() {
			p.LeaseUntil = in.LeaseUntil
			if d := in.LeaseUntil.Sub(now); d > 0 {
				p.LeaseLeft = d.Round(time.Second)
			}
		}
		if t, ok := lastByIntent[in.ID]; ok {
			p.LastStep = t.Step
			p.LastTool = t.Tool
			p.LastKind = t.Kind
			p.LastActivity = t.CreatedAt
		}
		if t, ok := lastErrByIntent[in.ID]; ok {
			p.LastError = traceText(t, 120)
		}
		out = append(out, p)
	}
	return out
}

// traceText extracts the human text a trace payload carries ({"text":
// ...} / {"extra": ...}), bounded.
func traceText(t core.Trace, n int) string {
	var p struct {
		Text  string `json:"text"`
		Extra string `json:"extra"`
	}
	if len(t.Payload) > 0 {
		_ = json.Unmarshal(t.Payload, &p)
	}
	s := strings.TrimSpace(p.Text)
	if s == "" {
		s = strings.TrimSpace(p.Extra)
	}
	return truncateStr(s, n)
}

// renderLivePasses renders the LIVE EXECUTION case-file section. Empty
// string when nothing is in flight (a quiet campaign does not carry an
// empty section).
func renderLivePasses(passes []LivePass) string {
	if len(passes) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("LIVE EXECUTION (passes running right now; intent ids work with steer_work (course-correct) and kill_work (retire a wedged pass)):\n")
	for _, p := range passes {
		line := fmt.Sprintf("  - intent=%s kind=%s", shortID(p.IntentID), p.Kind)
		if p.AttemptID != "" {
			line += " attempt=" + shortID(p.AttemptID)
		}
		line += " state=" + string(p.State)
		if p.Owner != "" {
			line += " owner=" + p.Owner
		}
		if p.Goal != "" {
			line += " goal=" + truncateStr(p.Goal, 40)
		}
		b.WriteString(line + "\n")
		detail := "      "
		if !p.StartedAt.IsZero() {
			detail += fmt.Sprintf("running %s", p.Elapsed)
		} else {
			detail += "claimed (not started)"
		}
		if p.LeaseLeft > 0 {
			detail += fmt.Sprintf(" | lease left %s", p.LeaseLeft)
		}
		if p.MaxTurns > 0 || p.TurnsUsed > 0 {
			detail += fmt.Sprintf(" | turns %d/%s", p.TurnsUsed, orDash(intOrEmpty(p.MaxTurns)))
		}
		if p.Budget > 0 && p.TokensUsed > 0 {
			detail += fmt.Sprintf(" | tokens %d/%d", p.TokensUsed, p.Budget)
		}
		if p.LastTool != "" {
			detail += fmt.Sprintf(" | last tool %s (step %d", p.LastTool, p.LastStep)
			if !p.LastActivity.IsZero() {
				// Deterministic rendering (C9): absolute timestamp keeps
				// the case-file digest stable across identical states.
				detail += ", at " + p.LastActivity.UTC().Format(time.RFC3339)
			}
			detail += ")"
		} else if !p.LastActivity.IsZero() {
			detail += " | last activity at " + p.LastActivity.UTC().Format(time.RFC3339)
		}
		b.WriteString(detail + "\n")
		if p.LastError != "" {
			fmt.Fprintf(&b, "      last error: %s\n", p.LastError)
		}
		if p.MutationHost != "" {
			fmt.Fprintf(&b, "      holds the mutation lease for host %s\n", p.MutationHost)
		}
		fmt.Fprintf(&b, "      objective: %s\n", truncateStr(p.Objective, 100))
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// intOrEmpty renders 0 as "-" for compact read-model lines.
func intOrEmpty(n int) string {
	if n == 0 {
		return "-"
	}
	return fmt.Sprintf("%d", n)
}
