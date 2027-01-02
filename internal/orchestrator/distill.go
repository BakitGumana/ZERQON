package orchestrator

// The wrap-up distiller (Phase 5.1): a finished campaign's
// earned knowledge - proven powers, evidence-graded findings, dead
// approaches - becomes a skill pack in the distilled directory, which the
// next campaign against the same target loads into its exploiter briefing.
// Everything is program-computed from the ledger and the evidence store;
// nothing is asked of a model.
//
// Failures are logged, never fatal: distillation runs after the campaign
// already finished, and a missing pack is the pre-5.1 status quo.

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/cleantext"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/skills"
)

// distillCampaign collects the finished campaign's learnings and writes
// the pack. Called from the terminal hook.
func distillCampaign(taskID string, rc RuntimeConfig, g *graph.Service, q Queue, f *Frontier) {
	if g == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	l := skills.CampaignLearnings{Target: rc.Target}
	if t, err := g.Task(ctx, taskID); err == nil && t != nil {
		if l.Target == "" {
			l.Target = t.Target
		}
	}
	l.Host = normalizeHost(l.Target)

	// Proven powers: the capability ledger's HELD entries.
	if nodes, err := g.Nodes(ctx, taskID); err == nil {
		for i := len(nodes) - 1; i >= 0 && len(l.Capabilities) < 12; i-- {
			n := nodes[i]
			if n.Kind != core.NodeFact || !strings.HasPrefix(n.Title, capabilityTitle+":") {
				continue
			}
			if c, ok := capabilityOf(n.Body); ok && c.Status == "held" {
				l.Capabilities = append(l.Capabilities, cleantext.OneLine(
					fmt.Sprintf("%s can %s %s (evidence: %s)", c.Holder, c.Verb, c.Object, c.Evidence)))
			}
		}
		// Gate constants ride too: the next campaign should know the
		// routes that are gated without re-probing them.
		for _, cg := range gatesOf(nodes, 8) {
			l.DeadEnds = append(l.DeadEnds, cleantext.OneLine(fmt.Sprintf("%s%s is gated (%s) - cite the gate before probing",
				orDash(cg.Gate.Host), cg.Gate.Path, cg.Gate.Reason)))
		}
	}

	// Findings: proven ones only. The next campaign reads the pack as earned
	// knowledge, so an unproven claim would come back there as a fact.
	if rc.EvidenceStore != nil {
		if finds, err := rc.EvidenceStore.ListFindings(ctx, taskID, 200); err == nil {
			for _, fd := range finds {
				switch {
				case fd.Verdict != evidence.VerdictVerified:
					l.Unproven++
				case len(l.Findings) < 8:
					// Target-text hygiene (inventory #9): the pack is read
					// by the NEXT campaign as guidance text - a planted
					// title must arrive as one visible line, not as
					// multi-line or invisible-character prose.
					l.Findings = append(l.Findings, cleantext.OneLine(fmt.Sprintf("%s — %s [%s]", fd.Title, orDash(fd.URL), fd.Verdict)))
				}
			}
		}
	}

	// Dead approaches: the terminal intents that FAILED, with their
	// approach lines - the journal's dead ends, durable in the pack.
	if rq, ok := q.(RecentQueue); ok {
		if rec, err := rq.Recent(ctx, taskID, 24); err == nil {
			for _, in := range rec {
				if in.State == core.IntentFailed && strings.TrimSpace(in.Approach) != "" {
					l.DeadEnds = append(l.DeadEnds, cleantext.OneLine(
						fmt.Sprintf("%s — approach: %s (%s)", truncateStr(objectiveText(in), 80),
							truncateStr(in.Approach, 80), truncateStr(orDefault(in.ResultSummary, "failed"), 60))))
				}
			}
		}
	}

	// Mechanism tags from the frontier cells (the campaign's own coverage
	// vocabulary).
	if f != nil {
		seen := map[string]bool{}
		for _, c := range f.Cells() {
			if !seen[c.Mechanism] {
				seen[c.Mechanism] = true
				l.Tags = append(l.Tags, c.Mechanism)
			}
		}
	}

	path, err := skills.WriteDistilled(skills.DistilledDir(), l)
	if err != nil {
		log.Printf("orchestrator: skill distillation task=%s: %v", taskID, err)
		return
	}
	log.Printf("orchestrator: skill distillation task=%s wrote %s (powers=%d findings=%d dead_ends=%d)",
		taskID, path, len(l.Capabilities), len(l.Findings), len(l.DeadEnds))
}
