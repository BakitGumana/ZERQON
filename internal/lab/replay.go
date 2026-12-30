package lab

// Replay: reconstruct one recorded campaign run for offline debugging - the
// planner's decisions, the workers' activity, the attempt ledger, the goals
// and the reported findings - WITHOUT a target and WITHOUT a model. Everything
// comes from the artifacts the harness already recorded (the report JSON's
// traces, knowledge snapshot and findings). Replay observes; it never re-runs
// anything and never changes runtime behaviour.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// ReplayDecision is one planner decision reconstructed from its plan trace.
type ReplayDecision struct {
	Seq       int
	Action    string
	Detail    string // objective, goal count, intents dispatched, hint ...
	Changes   int64  // changes_since: observations the planner had seen
	PromptEst int    // estimated prompt tokens for this decision
	At        time.Time
}

// ReplayEvent is one non-decision trace line (worker activity, policy gates,
// findings, finishes) in the merged timeline.
type ReplayEvent struct {
	At    time.Time
	Role  string
	Kind  string
	Tool  string
	Text  string
	Step  int
	Extra string // small payload extras (bytes, exit, status, traffic id)
}

// ReplayTimeline is one run's full reconstruction.
type ReplayTimeline struct {
	CaseID     string
	Category   Category
	Repetition int
	Pass       bool
	Terminal   string
	Finished   bool
	Status     string
	RunError   string
	Tokens     int64
	Duration   float64

	Decisions []ReplayDecision
	Events    []ReplayEvent

	Goals    []knowledge.Goal
	Attempts []knowledge.Attempt
	Findings []string // rendered "title (verdict/severity)" lines

	// BudgetLeft is the last planner-reported token budget remaining
	// (0 when no decision reported it).
	BudgetLeft int64
}

// BuildTimeline reconstructs one run's timeline from its recorded artifacts.
// Traces arrive newest-first in the report; everything is re-sorted into
// campaign order (by timestamp, then trace id for ties).
func BuildTimeline(res RunResult) ReplayTimeline {
	t := ReplayTimeline{
		CaseID: res.CaseID, Category: res.Category, Repetition: res.Repetition,
		Pass: res.GoalCompleted, Terminal: res.Terminal, Finished: res.Finished,
		Status: res.Status, RunError: res.RunError,
		Tokens: res.Tokens, Duration: res.DurationSec,
	}

	traces := append([]core.Trace(nil), res.Traces...)
	sort.SliceStable(traces, func(i, j int) bool {
		if !traces[i].CreatedAt.Equal(traces[j].CreatedAt) {
			return traces[i].CreatedAt.Before(traces[j].CreatedAt)
		}
		return traces[i].ID < traces[j].ID
	})

	decisionSeq := 0
	for _, tr := range traces {
		payload := tracePayload(tr)
		if tr.Role == "planner" {
			decisionSeq++
			d := ReplayDecision{
				Seq: decisionSeq, Action: str(payload, "action"), At: tr.CreatedAt,
				Changes:   int64(num(payload, "changes_since")),
				PromptEst: int(num(payload, "prompt_est_tokens")),
			}
			if v := int64(num(payload, "tokens_left")); v > 0 {
				t.BudgetLeft = v
			}
			switch d.Action {
			case "add_intent":
				d.Detail = clip(str(payload, "objective"), 120)
			case "dispatched":
				d.Detail = fmt.Sprintf("%d intent(s) dispatched", int(num(payload, "intents")))
			case "add_goal":
				d.Detail = clip(str(payload, "detail"), 120)
			case "goal_decomposition":
				d.Detail = fmt.Sprintf("%d goal(s) decomposed", int(num(payload, "goals")))
			case "noop", "refused":
				parts := []string{}
				if h := str(payload, "hint"); h != "" {
					parts = append(parts, "hint: "+h)
				}
				if r := str(payload, "reason"); r != "" {
					parts = append(parts, "reason: "+r)
				}
				d.Detail = strings.Join(parts, "; ")
			}
			t.Decisions = append(t.Decisions, d)
			continue
		}
		ev := ReplayEvent{
			At: tr.CreatedAt, Role: tr.Role, Kind: tr.Kind, Tool: tr.Tool,
			Step: tr.Step,
		}
		switch tr.Kind {
		case "finding":
			ev.Text = clip(str(payload, "text"), 200)
		case "answer", "finish":
			ev.Text = clip(firstLine(str(payload, "text", "summary")), 160)
		case "tool_call":
			ev.Text = clip(str(payload, "text"), 140)
		default:
			ev.Text = clip(str(payload, "text", "summary", "error"), 120)
		}
		if b := num(payload, "bytes"); b > 0 {
			ev.Extra = fmt.Sprintf("bytes=%d", int64(b))
		}
		if r := str(payload, "risk"); r != "" {
			ev.Extra = joinNonEmpty(ev.Extra, "risk="+r)
		}
		if s := num(payload, "status"); s != 0 {
			ev.Extra = joinNonEmpty(ev.Extra, fmt.Sprintf("status=%d", int(s)))
		}
		t.Events = append(t.Events, ev)
	}

	if snap := res.Knowledge; snap != nil {
		t.Goals = append([]knowledge.Goal(nil), snap.Goals...)
		t.Attempts = append([]knowledge.Attempt(nil), snap.Attempts...)
		for _, f := range snap.Findings {
			t.Findings = append(t.Findings, fmt.Sprintf("%s (%s)", f.Title, f.Status))
		}
	}
	for _, f := range res.CoreFindings {
		t.Findings = append(t.Findings, fmt.Sprintf("%s (%s/%s)", f.Title, f.Verdict, f.Severity))
	}
	return t
}

// Explanation is one "why" answer in the debugger view.
type Explanation struct {
	Question string
	Answer   string // may be multi-line
}

// ExplainRun answers the four debugger questions for one run:
// why the planner selected its objectives, why attempts were rejected,
// what evidence changed conclusions, and why the campaign finished
// (or did not).
func ExplainRun(res RunResult) []Explanation {
	out := []Explanation{}
	snap := res.Knowledge
	timeline := BuildTimeline(res)

	// 1. Why the objectives.
	var q1 strings.Builder
	if snap != nil && len(snap.Goals) > 0 {
		fmt.Fprintf(&q1, "the goal was decomposed into %d goal(s); %d proved, %d still open:\n",
			len(snap.Goals), countGoals(snap, "proved"), countGoals(snap, "open"))
		for _, g := range snap.Goals {
			fmt.Fprintf(&q1, "  [%s] %s\n", g.Status, g.Title)
		}
	} else {
		q1.WriteString("no goal decomposition recorded (the planner never got that far)")
	}
	intents := 0
	for _, d := range timeline.Decisions {
		if d.Action == "add_intent" {
			intents++
		}
	}
	fmt.Fprintf(&q1, "the planner issued %d intent(s) across %d decision(s).", intents, res.PlannerCalls)
	out = append(out, Explanation{Question: "Why these objectives?", Answer: q1.String()})

	// 2. Why attempts were rejected (or never valid).
	var q2 strings.Builder
	rejected := 0
	if snap != nil {
		for _, a := range snap.Attempts {
			if a.Valid && a.Result != knowledge.ResultInconclusive {
				continue
			}
			rejected++
			fmt.Fprintf(&q2, "  attempt %s: state=%s result=%s valid=%v\n", a.ID, a.State, a.Result, a.Valid)
			if obj := clip(a.Objective, 110); obj != "" {
				fmt.Fprintf(&q2, "    objective: %s\n", obj)
			}
			if a.ChangedBecause != "" {
				fmt.Fprintf(&q2, "    repeated because: %s\n", a.ChangedBecause)
			}
		}
	}
	if rejected == 0 {
		q2.WriteString("no invalid or inconclusive attempts recorded")
	}
	out = append(out, Explanation{Question: "Why were attempts rejected?", Answer: q2.String()})

	// 3. What evidence changed conclusions.
	var q3 strings.Builder
	flipped := 0
	if snap != nil {
		evByID := map[string]knowledge.Evidence{}
		for _, ev := range snap.Evidence {
			evByID[ev.ID] = ev
		}
		for _, h := range snap.Hypotheses {
			if h.Status == knowledge.HypothesisOpen {
				continue
			}
			flipped++
			resolved := "unresolved"
			if h.ResolvedBy != "" {
				resolved = "attempt " + h.ResolvedBy
			}
			fmt.Fprintf(&q3, "  [%s] %s\n    settled by %s\n", h.Status, h.Statement, resolved)
			for _, id := range append(append([]string(nil), h.Supporting...), h.Contradicting...) {
				if ev, ok := evByID[id]; ok {
					fmt.Fprintf(&q3, "    - %s %s: %s\n", ev.Polarity, ev.Kind, clip(ev.Summary, 100))
				}
			}
		}
	}
	if flipped == 0 {
		q3.WriteString("no hypothesis ever settled - the campaign never closed a question")
	}
	out = append(out, Explanation{Question: "What evidence changed conclusions?", Answer: q3.String()})

	// 4. Why it finished (or did not).
	var q4 strings.Builder
	who := "the campaign reached its own terminal"
	if !res.Finished {
		who = "THE HARNESS WALL CLOCK cut the campaign (not the engine's decision)"
	}
	fmt.Fprintf(&q4, "%s: terminal=%q status=%q after %.1fs and %d tokens.\n", who, res.Terminal, res.Status, res.DurationSec, res.Tokens)
	if timeline.BudgetLeft > 0 {
		fmt.Fprintf(&q4, "last planner report: %d tokens of budget left.\n", timeline.BudgetLeft)
	}
	if res.RunError != "" {
		fmt.Fprintf(&q4, "run error: %s\n", res.RunError)
	}
	if res.FaultsTriggered > 0 {
		fmt.Fprintf(&q4, "faults were injected (%d triggered); post-fault progress: %v.\n", res.FaultsTriggered, res.PostFaultProgress)
	}
	if n := res.ModelHarnessFailures; n > 0 {
		fmt.Fprintf(&q4, "%d of %d model failures were harness-induced (context deadline during teardown).\n", n, res.ModelFailures)
	}
	out = append(out, Explanation{Question: "Why did it finish?", Answer: q4.String()})
	return out
}

// RenderReplay renders the timeline as operator-readable text. tail limits
// the worker-activity section to the last N events (0 = all).
func RenderReplay(t ReplayTimeline, tail int) string {
	var b strings.Builder
	status := "PASS"
	if !t.Pass {
		status = "FAIL"
	}
	// The kill marker keys on the terminal reason, not the Finished flag:
	// reports recorded before the flag existed default to false, and a run
	// that ended in an error is not a clock kill either.
	kill := ""
	if core.TerminalReason(t.Terminal) == core.ReasonTimeout {
		kill = " — KILLED BY HARNESS WALL CLOCK"
	}
	fmt.Fprintf(&b, "=== %s [%s] rep %d — %s%s\n", t.CaseID, t.Category, t.Repetition, status, kill)
	fmt.Fprintf(&b, "terminal: %q (status %q) · %.1fs · %d tokens · %d planner decision(s)\n",
		t.Terminal, t.Status, t.Duration, t.Tokens, len(t.Decisions))
	if t.RunError != "" {
		fmt.Fprintf(&b, "run error: %s\n", t.RunError)
	}
	fmt.Fprintf(&b, "\n-- planner decisions (%d) --\n", len(t.Decisions))
	for _, d := range t.Decisions {
		line := fmt.Sprintf("#%-2d %-18s", d.Seq, d.Action)
		if d.Detail != "" {
			line += " " + d.Detail
		}
		if d.PromptEst > 0 {
			line += fmt.Sprintf("  [prompt≈%d]", d.PromptEst)
		}
		if d.Changes > 0 {
			line += fmt.Sprintf("  [changes_since=%d]", d.Changes)
		}
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "\n-- worker activity (%d event(s)) --\n", len(t.Events))
	events := t.Events
	skipped := 0
	if tail > 0 && len(events) > tail {
		skipped = len(events) - tail
		events = events[skipped:]
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "  … %d earlier event(s) elided (--tail 0 to show everything) …\n", skipped)
	}
	for _, ev := range events {
		ts := ev.At.Format("15:04:05")
		line := fmt.Sprintf("%s %-10s %-11s", ts, clip(ev.Role, 10), ev.Kind)
		if ev.Tool != "" {
			line += " " + ev.Tool
		}
		if ev.Text != "" {
			line += "  " + ev.Text
		}
		if ev.Extra != "" {
			line += "  (" + ev.Extra + ")"
		}
		b.WriteString(line + "\n")
	}
	writeGoalsAndAttempts(&b, t)
	return b.String()
}

// RenderExplain renders the four "why" answers.
func RenderExplain(res RunResult) string {
	var b strings.Builder
	t := BuildTimeline(res)
	status := "PASS"
	if !t.Pass {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "=== why %s [%s] rep %d — %s (terminal %q)\n\n",
		res.CaseID, res.Category, res.Repetition, status, res.Terminal)
	for _, ex := range ExplainRun(res) {
		fmt.Fprintf(&b, "? %s\n%s\n\n", ex.Question, ex.Answer)
	}
	return b.String()
}

func writeGoalsAndAttempts(b *strings.Builder, t ReplayTimeline) {
	if len(t.Goals) > 0 {
		fmt.Fprintf(b, "\n-- goals (%d) --\n", len(t.Goals))
		for _, g := range t.Goals {
			fmt.Fprintf(b, "[%s] %s\n", g.Status, clip(g.Title, 140))
		}
	}
	if len(t.Attempts) > 0 {
		fmt.Fprintf(b, "\n-- attempts (%d) --\n", len(t.Attempts))
		for _, a := range t.Attempts {
			fmt.Fprintf(b, "%s state=%s result=%s valid=%v %s\n",
				clip(a.ID, 12), a.State, a.Result, a.Valid, clip(a.Objective, 110))
			if a.ChangedBecause != "" {
				fmt.Fprintf(b, "      changed_because: %s\n", clip(a.ChangedBecause, 120))
			}
		}
	}
	if len(t.Findings) > 0 {
		fmt.Fprintf(b, "\n-- findings (%d) --\n", len(t.Findings))
		for _, f := range t.Findings {
			fmt.Fprintf(b, "- %s\n", clip(f, 160))
		}
	}
}

// RenderDecision reconstructs ONE planner decision from the recorded
// traces (C9 reproducibility): the decision payload - action, objective,
// the model that read the case file, the case-file digest - plus the
// activity immediately around it. found=false when the id is not a
// planner trace of this run.
func RenderDecision(res RunResult, traceID string) (string, bool) {
	var target *core.Trace
	idx := -1
	traces := append([]core.Trace(nil), res.Traces...)
	sort.SliceStable(traces, func(i, j int) bool {
		if !traces[i].CreatedAt.Equal(traces[j].CreatedAt) {
			return traces[i].CreatedAt.Before(traces[j].CreatedAt)
		}
		return traces[i].ID < traces[j].ID
	})
	for i := range traces {
		if traces[i].ID == traceID && traces[i].Role == "planner" {
			target = &traces[i]
			idx = i
			break
		}
	}
	if target == nil {
		return "", false
	}
	payload := tracePayload(*target)
	var b strings.Builder
	fmt.Fprintf(&b, "=== decision %s [%s rep %d] %s at %s\n",
		shortID(target.ID), res.CaseID, res.Repetition, str(payload, "action"),
		target.CreatedAt.Format(time.RFC3339))
	// The reproducibility anchors (C8/C9): which model read the case file,
	// and the digest of the case file it read.
	for _, k := range []string{"model", "casefile_hash", "prompt_est_tokens", "prompt_chars", "changes_since", "tokens_left"} {
		if v := str(payload, k); v != "" {
			fmt.Fprintf(&b, "  %s: %s\n", k, v)
		} else if f := num(payload, k); f != 0 {
			fmt.Fprintf(&b, "  %s: %.0f\n", k, f)
		}
	}
	if d := str(payload, "objective"); d != "" {
		fmt.Fprintf(&b, "  objective: %s\n", d)
	}
	if d := str(payload, "detail"); d != "" {
		fmt.Fprintf(&b, "  detail: %s\n", d)
	}
	if h := str(payload, "hint"); h != "" {
		fmt.Fprintf(&b, "  hint: %s\n", h)
	}
	if r := str(payload, "reason"); r != "" {
		fmt.Fprintf(&b, "  reason: %s\n", r)
	}
	// Context: the decisions and activity immediately around it.
	before, after := idx-3, idx+4
	if before < 0 {
		before = 0
	}
	if after > len(traces) {
		after = len(traces)
	}
	fmt.Fprintf(&b, "\n-- surrounding trace (%d event(s)) --\n", after-before)
	for i := before; i < after; i++ {
		tr := traces[i]
		marker := "    "
		if tr.ID == traceID {
			marker = ">>  "
		}
		fmt.Fprintf(&b, "%s%s %-9s %-11s %-14s", marker,
			tr.CreatedAt.Format("15:04:05"), clip(tr.Role, 9), tr.Kind,
			clip(str(tracePayload(tr), "action"), 14))
		if txt := str(tracePayload(tr), "text", "summary", "objective", "reason"); txt != "" {
			fmt.Fprintf(&b, " %s", clip(txt, 110))
		}
		b.WriteString("\n")
	}
	return b.String(), true
}

// shortID bounds an id for display.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// tracePayload decodes a trace payload (additive: unknown shapes yield an
// empty map, never an error).
func tracePayload(tr core.Trace) map[string]any {
	if len(tr.Payload) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(tr.Payload, &m) != nil {
		return nil
	}
	return m
}

func str(vals map[string]any, keys ...string) string {
	if len(keys) == 0 {
		return ""
	}
	for _, k := range keys {
		if s, ok := vals[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func num(vals map[string]any, keys ...string) float64 {
	if len(keys) == 0 {
		return 0
	}
	for _, k := range keys {
		if f, ok := vals[k].(float64); ok {
			return f
		}
	}
	return 0
}

func countGoals(snap *knowledge.Snapshot, status string) int {
	n := 0
	for _, g := range snap.Goals {
		if g.Status == status {
			n++
		}
	}
	return n
}

func joinNonEmpty(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " " + b
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
