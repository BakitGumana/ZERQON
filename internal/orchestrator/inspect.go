package orchestrator

// inspect.go answers a planner's DecisionInspect: a bounded, read-only view
// of the canonical assessment graph. Inspection is not an action and changes
// nothing; the planner receives the rendered answer on its next turn.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

// resolveEvidence finds one evidence record by full id or the 8-char
// prefix the case file renders. Only exact/prefixed matches count - a
// miss is an honest miss, never a fuzzy substitution.
func resolveEvidence(snap *knowledge.Snapshot, id string) (knowledge.Evidence, bool) {
	for _, ev := range snap.Evidence {
		if ev.ID == id {
			return ev, true
		}
	}
	if len(id) == 8 {
		for _, ev := range snap.Evidence {
			if len(ev.ID) > 8 && ev.ID[:8] == id {
				return ev, true
			}
		}
	}
	return knowledge.Evidence{}, false
}

func (e *Engine) inspectKnowledge(ctx context.Context, ks *knowledge.Service, campaignID string, req *InspectRequest) (string, error) {
	if req == nil {
		return "", errors.New("nil request")
	}
	if strings.TrimSpace(req.Target) == "" && strings.TrimSpace(req.EntityID) == "" &&
		strings.TrimSpace(req.AttemptID) == "" && strings.TrimSpace(req.HypothesisID) == "" &&
		strings.TrimSpace(req.FindingID) == "" && strings.TrimSpace(req.EvidenceID) == "" &&
		req.SinceSeq <= 0 {
		return "", errors.New("no selector provided")
	}
	snap, err := ks.Snapshot(ctx, campaignID)
	if err != nil {
		return "", err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 40 {
		limit = 40
	}
	var b strings.Builder
	fmt.Fprintf(&b, "campaign=%s seq=%d\n", campaignID, snap.Seq)

	if id := strings.TrimSpace(req.AttemptID); id != "" {
		found := false
		for _, a := range snap.Attempts {
			if a.ID != id {
				continue
			}
			found = true
			fmt.Fprintf(&b, "ATTEMPT %s: objective=%s approach=%s state=%s result=%s valid=%t failure=%s\n",
				a.ID, a.Objective, a.Approach, a.State, orDash(string(a.Result)), a.Valid, orDash(string(a.Failure)))
			fmt.Fprintf(&b, "  signature=%s changed_because=%s summary=%s\n",
				a.Signature(), orDash(a.ChangedBecause), truncateStr(a.Summary, 300))
			if len(a.EvidenceIDs) > 0 {
				for _, ev := range snap.Evidence {
					if containsString(a.EvidenceIDs, ev.ID) {
						fmt.Fprintf(&b, "  evidence %s [%s/%s] %s\n", ev.ID, ev.Kind, ev.Trust, truncateStr(ev.Summary, 240))
					}
				}
			}
			if len(a.FindingIDs) > 0 {
				fmt.Fprintf(&b, "  findings=%s\n", strings.Join(a.FindingIDs, ","))
			}
		}
		if !found {
			return "", fmt.Errorf("attempt %s not found", id)
		}
	}

	// Evidence detail (Phase 2B): one immutable observation rendered with
	// every recorded dimension. The case file pins summaries; this is the
	// bounded full read the model requests when a summary is not enough.
	if id := strings.TrimSpace(req.EvidenceID); id != "" {
		ev, found := resolveEvidence(snap, id)
		if !found {
			return "", fmt.Errorf("evidence %s not found", id)
		}
		fmt.Fprintf(&b, "EVIDENCE %s\n", ev.ID)
		fmt.Fprintf(&b, "  kind=%s trust=%s source=%s\n", ev.Kind, ev.Trust, orDash(ev.Source))
		fmt.Fprintf(&b, "  summary=%s\n", truncateStr(orDash(ev.Summary), 400))
		fmt.Fprintf(&b, "  content_hash=%s observed_at=%s recorded_seq=%d\n",
			orDash(ev.ContentHash), ev.ObservedAt.Format(time.RFC3339), ev.RecordedSeq)
		if ev.ArtifactRef != "" {
			fmt.Fprintf(&b, "  artifact=%s\n", truncateStr(ev.ArtifactRef, 200))
		}
		if ev.AttemptID != "" {
			fmt.Fprintf(&b, "  attempt=%s\n", ev.AttemptID)
		}
		if ev.HypothesisID != "" {
			fmt.Fprintf(&b, "  hypothesis=%s\n", ev.HypothesisID)
		}
		if len(ev.FindingIDs) > 0 {
			fmt.Fprintf(&b, "  findings=%s\n", strings.Join(ev.FindingIDs, ","))
		}
		if len(ev.EntityIDs) > 0 {
			fmt.Fprintf(&b, "  entities=%s\n", strings.Join(ev.EntityIDs, ","))
		}
		if ev.Polarity != "" {
			fmt.Fprintf(&b, "  polarity=%s\n", ev.Polarity)
		}
		if ev.Correlation != "" {
			fmt.Fprintf(&b, "  correlation=%s\n", truncateStr(ev.Correlation, 160))
		}
	}

	if id := strings.TrimSpace(req.HypothesisID); id != "" {
		found := false
		for _, h := range snap.Hypotheses {
			if h.ID == id {
				found = true
				fmt.Fprintf(&b, "HYPOTHESIS %s [%s] %s\n", h.ID, h.Status, h.Statement)
				if h.Rationale != "" {
					fmt.Fprintf(&b, "  rationale=%s\n", truncateStr(h.Rationale, 200))
				}
				evs, _ := ks.EvidenceForHypothesis(ctx, campaignID, id)
				for _, ev := range evs {
					fmt.Fprintf(&b, "  evidence %s [%s/%s] %s\n", ev.ID, ev.Kind, ev.Trust, truncateStr(ev.Summary, 240))
				}
			}
		}
		if !found {
			return "", fmt.Errorf("hypothesis %s not found", id)
		}
	}

	if id := strings.TrimSpace(req.FindingID); id != "" {
		found := false
		for _, f := range snap.Findings {
			if f.ID == id {
				found = true
				fmt.Fprintf(&b, "FINDING %s [%s/%s] %s\n", f.ID, f.Status, orFindingSev(f.Severity), f.Title)
				if f.Description != "" {
					fmt.Fprintf(&b, "  description=%s\n", truncateStr(f.Description, 300))
				}
				fmt.Fprintf(&b, "  required_evidence=%s\n", joinKinds(f.RequiredEvidenceKinds))
				evs, _ := ks.EvidenceForFinding(ctx, campaignID, id)
				for _, ev := range evs {
					fmt.Fprintf(&b, "  evidence %s [%s/%s] %s\n", ev.ID, ev.Kind, ev.Trust, truncateStr(ev.Summary, 240))
				}
			}
		}
		if !found {
			return "", fmt.Errorf("finding %s not found", id)
		}
	}

	if id := strings.TrimSpace(req.EntityID); id != "" {
		found := false
		for _, ent := range snap.Entities {
			if ent.ID != id {
				continue
			}
			found = true
			renderEntity(&b, &ent, snap, limit)
		}
		if !found {
			return "", fmt.Errorf("entity %s not found", id)
		}
	}

	if target := strings.TrimSpace(req.Target); target != "" {
		lower := strings.ToLower(target)
		shown := 0
		for _, ent := range snap.Entities {
			if !strings.Contains(strings.ToLower(ent.Key), lower) &&
				!strings.Contains(strings.ToLower(ent.Name), lower) {
				continue
			}
			if shown >= limit {
				fmt.Fprintf(&b, "  ... (entity match limit %d reached)\n", limit)
				break
			}
			renderEntity(&b, &ent, snap, limit)
			shown++
		}
		if shown == 0 {
			fmt.Fprintf(&b, "no entities matched %q\n", target)
		}
	}

	if req.SinceSeq > 0 {
		state, serr := ks.State(ctx, campaignID)
		if serr != nil {
			return "", serr
		}
		shown := 0
		for _, ch := range state.Changes {
			if ch.Seq <= req.SinceSeq {
				continue
			}
			if shown >= limit {
				fmt.Fprintf(&b, "  ... (change limit %d reached; latest seq=%d)\n", limit, snap.Seq)
				break
			}
			fmt.Fprintf(&b, "  change #%d %s %s %s\n", ch.Seq, ch.Kind, ch.RefID, truncateStr(ch.Summary, 160))
			shown++
		}
		if shown == 0 {
			fmt.Fprintf(&b, "no changes after seq %d\n", req.SinceSeq)
		}
	}

	out := strings.TrimSpace(b.String())
	if len(out) > 6000 {
		out = out[:5990] + "\n...[truncated]"
	}
	return out, nil
}

func renderEntity(b *strings.Builder, ent *knowledge.Entity, snap *knowledge.Snapshot, limit int) {
	fmt.Fprintf(b, "ENTITY %s [%s] name=%s key=%s seq=%d\n", ent.ID, ent.Kind, orDash(ent.Name), truncateStr(ent.Key, 160), ent.Seq)
	if len(ent.Data) > 0 {
		keys := make([]string, 0, len(ent.Data))
		for k := range ent.Data {
			keys = append(keys, k)
		}
		sortStrings(keys)
		shown := 0
		for _, k := range keys {
			if shown >= limit {
				break
			}
			fmt.Fprintf(b, "  attr %s=%v\n", k, truncateStr(fmt.Sprintf("%v", ent.Data[k]), 120))
			shown++
		}
	}
	rels := 0
	for _, r := range snap.Relations {
		if r.From != ent.ID && r.To != ent.ID {
			continue
		}
		if rels >= limit {
			break
		}
		fmt.Fprintf(b, "  relation %s -%s-> %s\n", r.From, r.Kind, r.To)
		rels++
	}
	for _, a := range snap.Attempts {
		if !containsString(a.TargetIDs, ent.ID) {
			continue
		}
		fmt.Fprintf(b, "  attempt %s [%s] %s result=%s valid=%t\n",
			a.ID, a.State, truncateStr(a.Objective, 80), orDash(string(a.Result)), a.Valid)
	}
	for _, c := range snap.Coverage {
		if c.SubjectID != ent.ID {
			continue
		}
		fmt.Fprintf(b, "  coverage %s [%s] method=%s: %s\n", c.ID, c.State, orDash(c.Method), truncateStr(c.Question, 80))
	}
}

func joinKinds(kinds []knowledge.EvidenceKind) string {
	out := make([]string, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, string(k))
	}
	return strings.Join(out, ",")
}
