package orchestrator

// Intent kind encoding: the objective carries a "[kind] " prefix that
// classifies the work (recon / exploit / audit / ...). The encoding survives
// the Postgres queue (objective is a column) and both writers use it: the
// worker selection keys on the kind, and the LLM planner emits the prefix in
// its intents. It is bookkeeping, not planning: WHAT work to queue is always
// the model's decision - the campaign is AI-planned only, with no
// deterministic planner behind the LLM.

import (
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
)

// Intent kind labels (also used by worker selection in deps.go).
const (
	IntentKindRecon   = "recon"
	IntentKindExploit = "exploit"
	IntentKindAudit   = "audit"
)

// IntentObjective renders a kind-prefixed objective.
func IntentObjective(kind, text string) string {
	return "[" + kind + "] " + strings.TrimSpace(text)
}

// kindOf extracts the kind from a "[kind] objective" prefix; unknown or
// unprefixed objectives count as generic work (neither recon nor exploit).
func kindOf(in core.Intent) string {
	o := in.Objective
	if !strings.HasPrefix(o, "[") {
		return ""
	}
	i := strings.Index(o, "]")
	if i < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(o[1:i]))
}

// objectiveText strips the kind prefix for display.
func objectiveText(in core.Intent) string {
	o := in.Objective
	if strings.HasPrefix(o, "[") {
		if i := strings.Index(o, "]"); i >= 0 {
			return strings.TrimSpace(o[i+1:])
		}
	}
	return o
}
