package orchestrator

// Hypothesis ledger rendering + fixation detectors (Phase 4.1):
// the case file renders the claim ledger (open claims first, then the
// refuted ones with their falsification evidence - the search-space memory
// the journal's per-approach dead ends do not carry), and two fixation
// detectors warn when the planner is stuck: single-route fixation (many
// passes on one route) and shallow switching (many one-shot objectives
// without depth). Both are advisory: the model still decides, the
// warnings are feedback it cannot miss.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Fixation bounds.
const (
	hypothesisDepth     = 16 // ledger entries rendered
	fixationRouteRuns   = 3  // passes on one route before the warning
	fixationShallowObjs = 4  // one-shot objectives before the warning
)

// renderHypotheses renders the ledger for the case file: OPEN claims (the
// live search space), then REFUTED ones (with their falsification
// evidence - never re-test the same way), then supported.
func renderHypotheses(hs []core.Hypothesis) string {
	var open, refuted, supported []core.Hypothesis
	for _, h := range hs {
		switch h.Status {
		case core.HypothesisOpen:
			open = append(open, h)
		case core.HypothesisRefuted:
			refuted = append(refuted, h)
		case core.HypothesisSupported:
			supported = append(supported, h)
		}
	}
	// Newest first within each group (the ledger is oldest-first).
	reverse := func(list []core.Hypothesis) {
		for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
			list[i], list[j] = list[j], list[i]
		}
	}
	reverse(open)
	reverse(refuted)
	reverse(supported)

	var b strings.Builder
	line := func(h core.Hypothesis) {
		s := "  [" + string(h.Status) + "] " + truncateStr(h.Statement, 120)
		if h.Evidence != "" {
			s += " | evidence: " + truncateStr(h.Evidence, 120)
		}
		b.WriteString(s + "\n")
	}
	wrote := false
	if len(open) > 0 {
		b.WriteString("  open claims:\n")
		for i, h := range open {
			if i >= hypothesisDepth {
				break
			}
			line(h)
			wrote = true
		}
	}
	if len(refuted) > 0 {
		b.WriteString("  REFUTED claims (falsified by a pass - re-testing needs a NEW approach, cite hypothesis_ref):\n")
		for i, h := range refuted {
			if i >= hypothesisDepth {
				break
			}
			line(h)
			wrote = true
		}
	}
	if len(supported) > 0 {
		b.WriteString("  supported claims:\n")
		for i, h := range supported {
			if i >= hypothesisDepth {
				break
			}
			line(h)
			wrote = true
		}
	}
	if !wrote {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// fixationWarnings reads the terminal history + live intents for stuck
// planning patterns. Deterministic, bounded.
func fixationWarnings(recent []core.Intent, intents []core.Intent) []string {
	terminal := append(append([]core.Intent{}, recent...), intents...)
	if len(terminal) < fixationRouteRuns {
		return nil
	}
	var out []string

	// single_route_fixation: one objective probed again and again. The
	// route key is the objective's normalized core (the dedupe key the
	// planner already computes), counted across ALL states.
	runs := map[string]int{}
	var maxObjective string
	max := 0
	for _, in := range terminal {
		key := strings.ToLower(strings.Join(strings.Fields(objectiveText(in)), " "))
		runs[key]++
		if runs[key] > max {
			max, maxObjective = runs[key], objectiveText(in)
		}
	}
	if max >= fixationRouteRuns {
		out = append(out, fmt.Sprintf(
			"single-route fixation: %d passes targeted the same objective (%q) - switch the mechanism class or the surface before dispatching it again",
			max, truncateStr(maxObjective, 80)))
	}

	// shallow_switching: many distinct objectives with exactly one
	// attempt and nothing to show - breadth without depth.
	oneShots := map[string]bool{}
	perObjective := map[string]int{}
	for _, in := range terminal {
		key := strings.ToLower(strings.Join(strings.Fields(objectiveText(in)), " "))
		perObjective[key]++
	}
	_ = oneShots
	distinctOnce := 0
	for _, n := range perObjective {
		if n == 1 {
			distinctOnce++
		}
	}
	if distinctOnce >= fixationShallowObjs {
		out = append(out, fmt.Sprintf(
			"shallow switching: %d objectives were tried exactly once and abandoned - pick one and take it deeper before opening more fronts",
			distinctOnce))
	}
	return out
}

// sortStrings is a tiny helper for deterministic fixation output.
func sortStrings(s []string) { sort.Strings(s) }
