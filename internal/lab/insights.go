package lab

// insights.go: derived per-run insights read from the artifacts the campaign
// already recorded (Phase 5). They never change runtime behaviour and never
// decide anything - they measure.
//
//   - Prompt economics: the planner traces carry the case file's estimated
//     token size (Phase 2A telemetry); the lab aggregates it per decision
//     so a context-budget change is visible in the lab report.
//   - Attempt recovery: the canonical attempt ledger shows retries of the
//     same structured signature; a failed/invalid attempt followed by a
//     later VALID attempt on the same signature is a recovery (Phase 3A's
//     attempt-level metadata, derived - no new runtime state).

import (
	"encoding/json"
	"sort"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

// promptStats is the per-run prompt-economics read.
type promptStats struct {
	Decisions int // planner traces carrying telemetry
	Mean      float64
	Max       int
}

// plannerPromptStats derives the case-file size per planner decision from
// the run's planner traces. Traces without telemetry (older runs) count as
// nothing - the mean covers only decisions that reported it.
func plannerPromptStats(traces []core.Trace) promptStats {
	var vals []int
	for _, tr := range traces {
		if tr.Role != "planner" {
			continue
		}
		if len(tr.Payload) == 0 {
			continue
		}
		var p struct {
			PromptEstTokens int `json:"prompt_est_tokens"`
		}
		if json.Unmarshal(tr.Payload, &p) != nil || p.PromptEstTokens <= 0 {
			continue
		}
		vals = append(vals, p.PromptEstTokens)
	}
	if len(vals) == 0 {
		return promptStats{}
	}
	sum := 0
	max := 0
	for _, v := range vals {
		sum += v
		if v > max {
			max = v
		}
	}
	return promptStats{Decisions: len(vals), Mean: float64(sum) / float64(len(vals)), Max: max}
}

// AttemptRecovery is the attempt-level retry outcome for one run.
type AttemptRecovery struct {
	// Retried is how many structured signatures were attempted again after
	// a failed/invalid prior attempt.
	Retried int `json:"retried"`
	// Recovered is how many of those retries completed a VALID attempt
	// (the retry learned something; the earlier failure did not erase it).
	Recovered int `json:"recovered"`
}

// Rate is the recovery share (0 when nothing was retried).
func (a AttemptRecovery) Rate() float64 {
	if a.Retried <= 0 {
		return 0
	}
	return float64(a.Recovered) / float64(a.Retried)
}

// deriveAttemptRecovery groups the canonical attempts by structured
// signature, newest-last, and scores each group: an invalid/failed attempt
// followed by any later attempt counts as a retry; a later VALID attempt
// counts as a recovery. Interrupted attempts (a restart's artifact) count
// as invalid priors - the retry after them is real work.
func deriveAttemptRecovery(snap *knowledge.Snapshot) AttemptRecovery {
	if snap == nil || len(snap.Attempts) == 0 {
		return AttemptRecovery{}
	}
	bySig := map[string][]knowledge.Attempt{}
	for _, a := range snap.Attempts {
		sig := a.Signature()
		if sig == "" {
			continue
		}
		bySig[sig] = append(bySig[sig], a)
	}
	out := AttemptRecovery{}
	for _, attempts := range bySig {
		if len(attempts) < 2 {
			continue
		}
		sort.Slice(attempts, func(i, j int) bool { return attempts[i].Seq < attempts[j].Seq })
		sawInvalid := false
		countedRetry := false
		recovered := false
		for _, a := range attempts {
			if !sawInvalid {
				if !a.Valid || a.Failure != "" {
					sawInvalid = true
				}
				continue
			}
			// A later attempt after an invalid prior: the retry happened
			// (counted once per signature).
			if !countedRetry {
				out.Retried++
				countedRetry = true
			}
			if a.Valid {
				recovered = true
			}
		}
		if recovered {
			out.Recovered++
		}
	}
	return out
}
