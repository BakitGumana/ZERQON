package orchestrator

// Tiered case-file memory (Phase 3.5): the journal is the HOT
// window - the newest journalDepth terminal intents, rendered in full. A
// long campaign forgets everything older, and the planner re-asks work
// that already finished. The COLD tier is program-computed rollups of the
// terminal intents beyond the window, grouped per goal: pass counts,
// the dead approaches, and the newest outcome lines. Deterministic - no
// model compaction - and bounded: N+50 intents render the same digest
// size as N+10.

import (
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Cold tier bounds.
const (
	// coldDepth is how far beyond the journal window the digest reaches.
	coldDepth = 32
	// coldMaxGroups caps the digest's per-goal groups (most active first).
	coldMaxGroups = 6
	// coldMaxLines caps the outcome lines per group (newest first).
	coldMaxLines = 2
)

// ColdDigest is one goal-group's rollup of terminal intents that fell out
// of the hot window.
type ColdDigest struct {
	Label    string // the goal's title, or the kind when unattributed
	Done     int
	Failed   int
	Last     []string // newest outcome lines, bounded
	DeadEnds []string // failed approaches (bounded, deduped)
	More     int      // older lines in this group beyond Last
}

// coldDigests rolls the terminal intents beyond the hot window into
// per-goal digests. newestFirst is the queue's Recent output (newest
// first); the HOT window is its first journalDepth entries - everything
// after rolls up.
func coldDigests(newestFirst []core.Intent, goalTitle func(id string) string) []ColdDigest {
	cold := newestFirst
	if len(cold) > journalDepth {
		cold = cold[journalDepth:]
	}
	if len(cold) == 0 {
		return nil
	}
	cold = cold[:minInt(len(cold), coldDepth)]
	byGoal := map[string]*ColdDigest{}
	var order []string
	for _, in := range cold {
		label := goalTitle(in.GoalID)
		if label == "" {
			label = kindOf(in) + " intents"
		}
		d := byGoal[label]
		if d == nil {
			d = &ColdDigest{Label: label}
			byGoal[label] = d
			order = append(order, label)
		}
		switch in.State {
		case core.IntentDone:
			d.Done++
		default:
			d.Failed++
		}
		line := truncateStr(objectiveText(in), 90) + " -> " + string(in.State) + ": " +
			truncateStr(orDefault(in.ResultSummary, "(no summary)"), 100)
		if len(d.Last) < coldMaxLines {
			d.Last = append(d.Last, line)
		} else {
			d.More++
		}
		if in.State == core.IntentFailed && in.Approach != "" && !containsString(d.DeadEnds, in.Approach) && len(d.DeadEnds) < coldMaxLines {
			d.DeadEnds = append(d.DeadEnds, truncateStr(in.Approach, 90))
		}
	}
	// Most active groups first (they carry the most memory), then label
	// order for determinism.
	out := make([]ColdDigest, 0, len(order))
	for _, label := range order {
		out = append(out, *byGoal[label])
	}
	// Stable activity sort: failed+done descending, ties keep seed order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if a.Done+a.Failed >= b.Done+b.Failed {
				break
			}
			out[j-1], out[j] = b, a
		}
	}
	if len(out) > coldMaxGroups {
		out = out[:coldMaxGroups]
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// renderColdDigest renders the digest lines for the case file.
func renderColdDigest(d ColdDigest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  - %s: %d done, %d failed", d.Label, d.Done, d.Failed)
	if len(d.DeadEnds) > 0 {
		fmt.Fprintf(&b, " | dead approaches: %s", strings.Join(d.DeadEnds, "; "))
	}
	if len(d.Last) > 0 {
		fmt.Fprintf(&b, " | %s", strings.Join(d.Last, "; "))
	}
	if d.More > 0 {
		fmt.Fprintf(&b, " (+%d older)", d.More)
	}
	return b.String()
}
