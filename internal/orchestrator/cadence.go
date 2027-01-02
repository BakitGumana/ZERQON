package orchestrator

// cadence.go: the planner's thinking cadence (C3) and the per-goal spend
// cap (C7). One decision per wake stays, but not every wake needs the same
// depth: a wake with work queued or in flight and a quiet state delta is a
// ROUTED CONTINUATION - the model emits the next batch without re-deriving
// strategy, over a compact case file. Material change (a new finding, a
// correction, a bounced finish, a stall) forces the full case file back.
//
// The spend cap makes measured cost binding: a goal that has burned 3x the
// median goal spend with zero learning must be abandoned or justified in
// one line - the planner cannot silently keep feeding a dead goal.

import (
	"fmt"
	"sort"
	"strings"
)

// routedContinuation reports whether this wake qualifies as a routed
// continuation: work is queued or in flight, the journal is quiet (nothing
// finished since the last wake), and no banner demands full attention.
// Corrections, bounced finishes, stalls, final reviews and wrap-ups always
// force full depth - those are the re-plan triggers.
func routedContinuation(view *PlanView) bool {
	if view == nil || !view.Strict {
		return false // the concurrent mode re-derives by design
	}
	if view.Correction != "" || view.FinishBounced || view.Stalled ||
		view.FinalReview || view.WrapUp || view.InspectResult != "" {
		return false // forced re-plan triggers
	}
	if len(view.Recent) > 0 {
		return false // something finished: the journal moved, full depth
	}
	if len(view.Findings) > 0 {
		return false // findings on the table: full depth
	}
	// Work pending or claimed: the queue is advancing on the last decision.
	return view.Claimed > 0 || view.Pending > 0
}

// compactSectionAllowlist is what a routed continuation keeps: the frame,
// the plan, the queue state, the frontier and the yield streaks - and the
// injection canary, which is MANDATORY in every shape the case file takes
// (a decision made without the tripwire armed is a decision the quarantine
// cannot vouch for). Everything else (graph, evidence, capabilities,
// recovery, journal...) returns when the depth does.
var compactSectionAllowlist = map[string]bool{
	"task":             true,
	"todolist":         true,
	"injection-canary": true,
	"intents":          true,
	"top-uncovered":    true,
	"goal-yield":       true,
	"reply":            true,
}

// filterCompactSections keeps the continuation allowlist and prepends the
// router banner to the task section.
func filterCompactSections(sections []caseSection, view *PlanView) []caseSection {
	out := make([]caseSection, 0, 6)
	for _, s := range sections {
		if !compactSectionAllowlist[s.name] {
			continue
		}
		if s.name == "task" {
			s.body = routerBanner(view) + s.body
		}
		out = append(out, s)
	}
	return out
}

// routerBanner is the continuation contract, rendered where the task frame
// usually opens.
func routerBanner(view *PlanView) string {
	var b strings.Builder
	b.WriteString("ROUTED CONTINUATION - work is queued or in flight and the state delta is quiet.\n")
	b.WriteString("Emit ONLY the next batch for the frontier below (or noop/wait) - do NOT re-derive strategy. ")
	b.WriteString("The full case file returns the moment a finding, a correction or a stall lands.\n")
	if view.GoalAttempts > 0 {
		fmt.Fprintf(&b, "Goal streak: %d unproductive goal-directed pass(es) in a row.\n", view.GoalAttempts)
	}
	b.WriteString("\n")
	return b.String()
}

// goalSpendCapRefusal (C7): a goal that has burned 3x the median goal spend
// with zero learning is a dead goal feeding. New intents for it must carry
// changed_because (one-line justification) or they are refused. Empty
// string = allowed.
func goalSpendCapRefusal(view *PlanView, goalID string, changedBecause string) string {
	if view == nil || len(view.GoalYield) == 0 {
		return ""
	}
	var row *GoalYield
	for i := range view.GoalYield {
		if view.GoalYield[i].GoalID == goalID {
			row = &view.GoalYield[i]
			break
		}
	}
	if row == nil {
		return ""
	}
	// The median productive-goal spend: goals with zero learning do not
	// drag the bar down - the median is over goals that LEARNED something.
	var learned []int64
	for _, r := range view.GoalYield {
		if r.Learned > 0 {
			learned = append(learned, r.Tokens)
		}
	}
	if len(learned) == 0 || row.Learned > 0 {
		return "" // the goal is producing: no cap
	}
	sort.Slice(learned, func(i, j int) bool { return learned[i] < learned[j] })
	median := learned[len(learned)/2]
	if median <= 0 || row.Tokens < 3*median {
		return ""
	}
	if strings.TrimSpace(changedBecause) != "" {
		return "" // justified in one line: allowed this once
	}
	return fmt.Sprintf("goal %q has burned %d tokens (3x the productive median) with zero learning - "+
		"abandon it (finish, or plan other goals) or re-queue with changed_because justifying ONE more line of work",
		truncateStr(row.Title, 60), row.Tokens)
}
