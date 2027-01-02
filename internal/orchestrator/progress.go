package orchestrator

// progress.go: the progress/yield ledger (Phase 3A). "Productive" is a
// program-computed property of one attempt, derived from what the attempt
// actually committed to the canonical graph - never from the model's prose:
//
//   - new findings (the findings brief grew across the attempt),
//   - new immutable evidence (the attempt committed tool observations),
//   - a valid test (a coverage cell advanced with a real result - a clean
//     negative IS learning),
//   - a hypothesis settled by a valid attempt.
//
// Invalid/inconclusive attempts, policy refusals and retries commit none
// of those and count as unproductive. The ledger feeds two things, both
// read-model or stop-guard only - it never selects goals, approaches or
// targets; the model decides what the numbers mean.
//
//  1. the goal_blocked stop guard (goalAttemptsExhausted): N consecutive
//     unproductive goal-directed passes close the campaign honestly.
//  2. the GOAL YIELD case-file section: per-goal attempts, productivity,
//     spend and distinct approaches, so the planner can pivot, narrow or
//     finish honestly looking at the real yield.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// attemptProgress is what one attempt actually committed. Measured by the
// strict chassis at completion from the canonical write it just made.
type attemptProgress struct {
	Evidence    int  // immutable evidence rows committed
	Valid       bool // the test completed validly (cell advanced)
	SettledHypo bool // a declared hypothesis was settled by a valid test
	NewFindings bool // the findings brief grew across the attempt
	Measured    bool // the chassis measured this attempt (strict path)
}

// productive reports whether the attempt learned anything the campaign
// did not already know.
func (p attemptProgress) productive() bool {
	return p.NewFindings || p.Evidence > 0 || p.Valid || p.SettledHypo
}

// infraFailure reports whether a failure class is an execution-layer fault
// (environment or provider) rather than a verdict on the target. Such a
// failure is neutral for the goal_blocked streak and feeds the infra breaker
// instead. Shared by the live accounting and the resume rebuild.
func infraFailure(c knowledge.FailureClass) bool {
	return c == knowledge.FailureEnvironment || c == knowledge.FailureProvider
}

// attemptLearned derives productivity from one canonical attempt record -
// the resume/rebuild path and the yield read model use this. An attempt
// that committed findings or NEW evidence, or completed validly, learned.
// Duplicate evidence (the same response for the same asset) is a link,
// not learning (C4).
func attemptLearned(a knowledge.Attempt) bool {
	return len(a.FindingIDs) > 0 || a.EvidenceNew > 0 || a.Valid
}

// attemptKindOf extracts the intent kind from a recorded attempt's
// kind-prefixed objective ("[exploit] gain admin access").
func attemptKindOf(a knowledge.Attempt) string {
	o := a.Objective
	if !strings.HasPrefix(o, "[") {
		return ""
	}
	if i := strings.Index(o, "]"); i > 0 {
		return strings.ToLower(strings.TrimSpace(o[1:i]))
	}
	return ""
}

// rebuildUnproductiveStreak rebuilds the goal_blocked streak from the
// canonical record on resume, so a restart does not hand the model a free
// reset. Walks terminal COMPLETED attempts newest-first: unproductive
// goal-directed passes increment the streak; any productive pass (or a
// goal proof, which the planner records as its own change) ends the walk.
// Interrupted attempts are neutral - the restart caused them, not the plan.
func rebuildUnproductiveStreak(snap *knowledge.Snapshot) int {
	if snap == nil || len(snap.Attempts) == 0 {
		return 0
	}
	attempts := append(snap.Attempts[:0:0], snap.Attempts...)
	sort.Slice(attempts, func(i, j int) bool { return attempts[i].Seq > attempts[j].Seq })
	streak := 0
	for _, a := range attempts {
		if a.State != knowledge.AttemptCompleted {
			continue
		}
		switch attemptKindOf(a) {
		case IntentKindExploit, IntentKindAudit:
			if attemptLearned(a) {
				return streak
			}
			if infraFailure(a.Failure) {
				continue // execution-layer fault: neutral, not "no learning"
			}
			streak++
		default:
			// Recon and untyped passes never increment; a productive one
			// still ends the streak (it mapped new ground).
			if attemptLearned(a) {
				return streak
			}
		}
		if streak >= 200 {
			break // bounded walk over very long campaigns
		}
	}
	return streak
}

// GoalYield is one goal's yield row: what the campaign spent on the goal
// and what it got. All fields derive from the canonical snapshot.
type GoalYield struct {
	GoalID      string
	Title       string
	Status      string
	Tried       int // terminal attempts
	Learned     int // attempts that committed findings/new evidence/valid results
	Streak      int // consecutive unproductive goal-directed passes, newest first
	Tokens      int64
	Turns       int
	Approaches  int // distinct structured signatures tried
	Findings    int // linked finding records
	EvidenceNew int // NEW evidence records committed
	EvidenceDup int // duplicate evidence records (re-linked, zero novelty)
	OpenHyp     int // open hypotheses naming this goal's surface
	LastResult  string

	// sigs is the distinct-signature scratch set behind Approaches.
	sigs map[string]bool
}

// goalYieldDepth bounds the rendered GOAL YIELD section.
const goalYieldDepth = 6

// buildGoalYield derives the per-goal yield rows from the canonical
// snapshot. Open goals first, then by attempts spent.
func buildGoalYield(snap *knowledge.Snapshot, goals []core.Goal) []GoalYield {
	if snap == nil || len(goals) == 0 {
		return nil
	}
	title := make(map[string]string, len(goals))
	status := make(map[string]string, len(goals))
	for _, g := range goals {
		title[g.ID] = g.Title
		status[g.ID] = string(g.Status)
	}
	rows := make(map[string]*GoalYield)
	for _, a := range snap.Attempts {
		if a.State == knowledge.AttemptRunning {
			continue
		}
		id := a.GoalID
		if id == "" {
			id = "(unassigned)"
		}
		row := rows[id]
		if row == nil {
			row = &GoalYield{GoalID: id, Title: title[id], Status: status[id]}
			if id == "(unassigned)" {
				row.Title = "(intents without a goal)"
			}
			rows[id] = row
		}
		row.Tried++
		row.Tokens += a.CostTokens
		row.Turns += a.Turns
		row.Findings += len(a.FindingIDs)
		row.EvidenceNew += a.EvidenceNew
		row.EvidenceDup += a.EvidenceDup
		if attemptLearned(a) {
			row.Learned++
		}
		if a.Result != "" {
			row.LastResult = string(a.Result)
		}
		if sig := a.Signature(); sig != "" && !isEmptySignature(sig) {
			if row.sigs == nil {
				row.sigs = map[string]bool{}
			}
			row.sigs[sig] = true
		}
	}
	// Open hypotheses per goal: rows keyed by the attempt's goal only.
	for _, h := range snap.Hypotheses {
		if h.Status != knowledge.HypothesisOpen {
			continue
		}
		for _, a := range snap.Attempts {
			if a.HypothesisID == h.ID && a.GoalID != "" {
				if row := rows[a.GoalID]; row != nil {
					row.OpenHyp++
				}
			}
		}
	}
	// Streaks per goal (newest-first within the goal's own attempts).
	for id, row := range rows {
		mine := make([]knowledge.Attempt, 0, row.Tried)
		for _, a := range snap.Attempts {
			if a.State != knowledge.AttemptCompleted || a.GoalID != id {
				continue
			}
			mine = append(mine, a)
		}
		sort.Slice(mine, func(i, j int) bool { return mine[i].Seq > mine[j].Seq })
		for _, a := range mine {
			if attemptLearned(a) {
				break
			}
			if infraFailure(a.Failure) {
				continue // execution-layer fault: neutral for the goal streak
			}
			row.Streak++
		}
	}
	out := make([]GoalYield, 0, len(rows))
	for _, row := range rows {
		row.Approaches = len(row.sigs)
		out = append(out, *row)
	}
	rank := func(r GoalYield) int {
		if r.Status == string(core.GoalOpen) {
			return 0
		}
		return 1
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return out[i].Tried > out[j].Tried
	})
	if len(out) > goalYieldDepth {
		out = out[:goalYieldDepth]
	}
	return out
}

// isEmptySignature reports whether a structured signature carries no
// dimensions at all ("||||"): the attempt fell back to objective/approach
// keying and does not count as a distinct STRUCTURED approach.
func isEmptySignature(sig string) bool {
	return strings.Trim(sig, "|") == "" || strings.Trim(sig, " |") == ""
}

// renderGoalYield renders the GOAL YIELD case-file section (Phase 3A).
func renderGoalYield(rows []GoalYield) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("GOAL YIELD (attempts, learning and spend per goal - pivot, narrow, or finish honestly when the yield says the goal is not coming):\n")
	for _, r := range rows {
		line := fmt.Sprintf("  - [%s] %s: %d attempt(s), %d learned, streak %d unproductive",
			orDash(r.Status), truncateStr(r.Title, 70), r.Tried, r.Learned, r.Streak)
		if r.Approaches > 0 {
			line += fmt.Sprintf(", %d distinct approach(es)", r.Approaches)
		}
		if r.Tokens > 0 || r.Turns > 0 {
			line += fmt.Sprintf(", spend %d tok / %d turns", r.Tokens, r.Turns)
		}
		if r.Findings > 0 || r.EvidenceNew > 0 || r.EvidenceDup > 0 {
			line += fmt.Sprintf(", produced %d finding(s) / %d new evidence", r.Findings, r.EvidenceNew)
			if r.EvidenceDup > 0 {
				// C4: the conversion view - duplicates are activity, not
				// discovery, and the model sees that number.
				line += fmt.Sprintf(" (+%d duplicate response(s))", r.EvidenceDup)
			}
		}
		if r.OpenHyp > 0 {
			line += fmt.Sprintf(", %d open hypothesis(ies)", r.OpenHyp)
		}
		if r.LastResult != "" {
			line += ", last result " + r.LastResult
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// renderCoverageDivergence (C5) computes the coverage cells whose claimed
// state is not backed by what they bound: covered with zero bound
// evidence, or "confirmed" only through a suspected finding. Self-declared
// coverage is negotiable; this section is the chassis's own audit of it.
func renderCoverageDivergence(snap *knowledge.Snapshot) string {
	if snap == nil {
		return ""
	}
	findings := make(map[string]knowledge.Finding, len(snap.Findings))
	for _, f := range snap.Findings {
		findings[f.ID] = f
	}
	type divergence struct {
		cell  knowledge.CoverageCell
		cause string
	}
	var out []divergence
	for _, c := range snap.Coverage {
		switch c.State {
		case knowledge.CoverageConfirmed, knowledge.CoverageSignal, knowledge.CoverageNoSignal:
		default:
			continue // in-progress/blocked/waived cells are not claims
		}
		if len(c.EvidenceIDs) == 0 {
			out = append(out, divergence{c, "state " + string(c.State) + " with ZERO bound evidence"})
			continue
		}
		// Covered only through proposed (unproven) findings: a proposed
		// grade is a claim, not a proof - the cell reads as covered on
		// unproven ground.
		provenBacking := c.ConfirmedBy != ""
		for _, eid := range c.EvidenceIDs {
			for _, f := range snap.Findings {
				linked := false
				for _, fid := range f.EvidenceIDs {
					if fid == eid {
						linked = true
						break
					}
				}
				if linked && f.Status == knowledge.FindingConfirmed {
					provenBacking = true
					break
				}
			}
			if provenBacking {
				break
			}
		}
		if !provenBacking && c.State == knowledge.CoverageConfirmed {
			out = append(out, divergence{c, "confirmed without any confirmed finding behind it"})
		}
	}
	if len(out) == 0 {
		return ""
	}
	sort.Slice(out, func(i, j int) bool { return out[i].cell.ID < out[j].cell.ID })
	var b strings.Builder
	b.WriteString("COVERAGE DIVERGENCE (cells whose claimed state the chassis cannot back - cover them with real evidence, or the claim is inflated):\n")
	for i, dv := range out {
		if i >= 8 {
			fmt.Fprintf(&b, "  … and %d more divergent cell(s)\n", len(out)-i)
			break
		}
		fmt.Fprintf(&b, "  - %s [%s] %s: %s\n", shortID(dv.cell.ID), dv.cell.State,
			truncateStr(dv.cell.Question, 70), dv.cause)
	}
	return b.String()
}

// renderRecovery renders the RECOVERY / FAILURES section (Phase 3C): the
// newest failed or interrupted attempts with their failure class, so the
// planner can tell transient infrastructure from a failed approach.
func renderRecovery(snap *knowledge.Snapshot) string {
	if snap == nil || len(snap.Attempts) == 0 {
		return ""
	}
	attempts := append(snap.Attempts[:0:0], snap.Attempts...)
	sort.Slice(attempts, func(i, j int) bool { return attempts[i].Seq > attempts[j].Seq })
	var picked []knowledge.Attempt
	for _, a := range attempts {
		if a.State == knowledge.AttemptCompleted && a.Failure == "" {
			continue
		}
		if a.State == knowledge.AttemptRunning {
			continue
		}
		picked = append(picked, a)
		if len(picked) >= 6 {
			break
		}
	}
	if len(picked) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("RECOVERY / FAILURES (recent failed or interrupted attempts with their class - transient infrastructure is not a failed approach; policy refusals are decisions, never retries):\n")
	for _, a := range picked {
		cls := string(a.Failure)
		if cls == "" {
			cls = "unknown"
		}
		line := fmt.Sprintf("  - %s [%s] failure=%s", shortID(a.ID), a.State, cls)
		if a.Valid {
			line += " (test was valid - the failure did not erase its result)"
		}
		if a.ChangedBecause != "" {
			line += " changed_because=" + truncateStr(a.ChangedBecause, 50)
		}
		b.WriteString(line + "\n")
		if a.Summary != "" {
			fmt.Fprintf(&b, "      %s\n", truncateStr(a.Summary, 160))
		}
	}
	return b.String()
}
