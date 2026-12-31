package web

// The Session Surface (GET /api/v2/tasks/{id}/surface): a read-only, per-task
// projection showing what the AI did and how it led to vulnerabilities.
//
// Honesty rules:
//   - Every edge is provenance from stored data (exploration edges, finding
//     intent ids, finding URLs, bound evidence). No inferred causation, no
//     invented links.
//   - Every vulnerability node carries a non-empty fix recommendation and a
//     source label (tool | ai | catalog | generic). Old rows with empty
//     remediation resolve through the catalog at read time.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/remediation"
)

// surfaceLane is one column of the Surface graph.
type surfaceLane string

const (
	laneAssets          surfaceLane = "assets"
	laneWork            surfaceLane = "work"
	laneVulnerabilities surfaceLane = "vulnerabilities"
	// The whiteboard frame: the planner's decisions (chronological, the
	// campaign's story) on the far left, the auto-written report (the
	// story's end) on the far right.
	lanePlan   surfaceLane = "plan"
	laneReport surfaceLane = "report"
)

// surfaceEdgeKind is the provenance of a link. Only stored relationships
// qualify; the projection never infers one.
type surfaceEdgeKind string

const (
	edgeSpawns      surfaceEdgeKind = "spawns"       // goal → intent (exploration edge)
	edgeYields      surfaceEdgeKind = "yields"       // intent → finding (finding.intent_id)
	edgeFoundOn     surfaceEdgeKind = "found_on"     // finding → asset (finding URL match)
	edgeEvidencedBy surfaceEdgeKind = "evidenced_by" // finding → proof (bound evidence/traffic)
	// edgeInformed marks the feedback loop: the finding existed in the
	// planner's case file when it made this decision (timestamps prove
	// it - the case file reads every recorded finding). The line the
	// whiteboard draws from a wave's findings into the next wave's plan.
	edgeInformed surfaceEdgeKind = "informed" // finding → plan decision (case file at decision time)
)

type surfaceTask struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Goal   string `json:"goal"`
	Mode   string `json:"mode"`
	Status string `json:"status"`
}

type surfaceRefs struct {
	IntentID   string `json:"intent_id,omitempty"`
	AssetID    string `json:"asset_id,omitempty"`
	FindingID  string `json:"finding_id,omitempty"`
	URL        string `json:"url,omitempty"`
	TrafficID  string `json:"traffic_id,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	ScanID     string `json:"scan_id,omitempty"`
}

type surfaceNode struct {
	ID   string      `json:"id"`
	Lane surfaceLane `json:"lane"`
	Kind string      `json:"kind"` // goal|intent|asset|finding
	// Label is the one-line display text; Detail the expandable body.
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
	// Work lane state (intent queue state / goal status).
	State string `json:"state,omitempty"`
	// Worker attribution and timestamps (read from stored traces): the
	// worker loop that claimed the intent and when its pass ran. Only
	// recorded facts - absent when no worker trace exists yet.
	Owner      string `json:"owner,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
	// Vulnerability lane fields.
	Severity          string `json:"severity,omitempty"`
	Verdict           string `json:"verdict,omitempty"`
	Status            string `json:"status,omitempty"`
	Remediation       string `json:"remediation,omitempty"`
	RemediationSource string `json:"remediation_source,omitempty"`
	// Proof-only: the evidence quote bound to the exchange and its verify
	// status (verbatim from the stored evidence row; never synthesized).
	Quote        string `json:"quote,omitempty"`
	VerifyStatus string `json:"verify_status,omitempty"`
	// Plan-decision-only: the planner's recorded decision, verbatim from
	// the plan trace - the action it took, the objectives it queued, its
	// stated reason and hint. Nothing inferred, nothing synthesized.
	Action     string   `json:"action,omitempty"`
	Objectives []string `json:"objectives,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Hint       string   `json:"hint,omitempty"`
	// Creator attribution (goal nodes): the engine's own "Task started"
	// root is the campaign's start marker.
	CreatedBy string `json:"created_by,omitempty"`
	// Finding-only: the module/check that reported it.
	Module string       `json:"module,omitempty"`
	Refs   *surfaceRefs `json:"refs,omitempty"`
}

type surfaceEdge struct {
	From string          `json:"from"`
	To   string          `json:"to"`
	Kind surfaceEdgeKind `json:"kind"`
}

type surfaceGraph struct {
	TaskID string         `json:"task_id"`
	Task   *surfaceTask   `json:"task,omitempty"`
	Nodes  []surfaceNode  `json:"nodes"`
	Edges  []surfaceEdge  `json:"edges"`
	Counts map[string]int `json:"counts,omitempty"`
}

// v2Surface renders the Session Surface projection.
func (s *Server) v2Surface(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	id := r.PathValue("id")
	ov, err := deps.Graph.Overview(r.Context(), id)
	if err != nil {
		if errors.Is(err, graph.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such task")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := deps.Evidence.ListFindings(r.Context(), id, 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Duplicate collapse (Phase 5.3 fix, defense in depth): rows written
	// before the stable-module fix can share a fingerprint (module+url+
	// title) — the same finding re-reported by another pass. The Surface
	// renders one card per distinct finding; the earliest row (the one
	// with the original pass's evidence) wins.
	findings = dedupByFingerprint(findings)
	// Worker attribution + pass timing come from the stored traces (the
	// only durable record of which worker loop ran an intent). Fail-open:
	// a trace read error leaves the chips/timestamps off, never a 500.
	traces, terr := deps.Graph.Traces(r.Context(), id, 500)
	if terr != nil {
		traces = nil
	}
	// Planner decisions are sparse while worker loops write hundreds of
	// tool/policy traces per pass: the newest-N window fills with worker
	// traffic and pushes the planner's earlier decisions out, so their cards
	// silently vanished mid-campaign. Fetch the planner's traces on their own
	// and merge them in - the plan lane must show every decision for the life
	// of the task, not just the ones inside the worker-trace window.
	if plans, perr := deps.Graph.SearchTraces(r.Context(), id, "planner", 500); perr == nil {
		traces = mergeSurfaceTraces(traces, plans)
	}
	// Report state: the auto-generated narrative is stored on the scan row
	// (nil store / read error = honestly pending, never a 500).
	narrative := false
	if s.Store != nil {
		if n, nerr := s.Store.GetScanNarrative(id); nerr == nil && n != nil {
			narrative = true
		}
	}
	writeJSON(w, http.StatusOK, buildSurface(ov, findings, evidenceRows(deps.Evidence, findings), traces, narrative))
}

// mergeSurfaceTraces combines trace lists newest-first, deduped by id. The
// Surface reads both the newest traces (worker attribution and pass timing)
// and the planner's own traces, which can fall outside a newest-N worker
// window; merging restores the full chronological plan lane.
func mergeSurfaceTraces(lists ...[]core.Trace) []core.Trace {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	seen := make(map[string]bool, total)
	out := make([]core.Trace, 0, total)
	for _, list := range lists {
		for _, tr := range list {
			if tr.ID != "" {
				if seen[tr.ID] {
					continue
				}
				seen[tr.ID] = true
			}
			out = append(out, tr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// dedupByFingerprint collapses findings that share the module-independent
// identity (url + title — the store's dedup identity without its source
// half) into one row, keeping the EARLIEST: it carries the original pass's
// evidence and intent link. Rows written before the stable-module fix
// embedded the intent id in the module, so the same finding re-reported by
// another pass landed under a different fingerprint; the Surface shows the
// finding once. (New rows dedup at ingest — the stable module.)
func dedupByFingerprint(findings []evidence.Finding) []evidence.Finding {
	seen := map[string]bool{}
	var out []evidence.Finding
	for _, f := range findings {
		key := f.Fingerprint
		if f.URL != "" || f.Title != "" {
			// Module-independent identity: same url+title from another
			// pass is the same finding, whatever module string it carried.
			key = evidence.Fingerprint("identity", f.URL, f.Title)
		}
		if key == "" {
			out = append(out, f) // no identity: never dropped
			continue
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// evidenceRows fetches the proof rows for every finding (read-only helper;
// per-finding failures degrade to no evidence edges, never to a 500).
func evidenceRows(st evidence.Store, findings []evidence.Finding) map[string][]evidence.Evidence {
	out := map[string][]evidence.Evidence{}
	if st == nil {
		return out
	}
	ctx := context.Background()
	for _, f := range findings {
		rows, err := st.ListEvidence(ctx, f.ID)
		if err != nil {
			continue
		}
		out[f.ID] = rows
	}
	return out
}

func buildSurface(ov *graph.Overview, findings []evidence.Finding, evRows map[string][]evidence.Evidence, traces []core.Trace, narrative bool) *surfaceGraph {
	g := &surfaceGraph{TaskID: ov.Task.ID, Nodes: []surfaceNode{}, Edges: []surfaceEdge{}}
	if ov.Task != nil {
		g.Task = &surfaceTask{
			ID: ov.Task.ID, Target: ov.Task.Target, Goal: ov.Task.Goal,
			Mode: ov.Task.Mode, Status: string(ov.Task.Status),
		}
	}

	// Per-intent trace facts: the worker loop that claimed it (engine
	// traces carry role worker-N) and the span of its recorded pass.
	type intentActivity struct {
		owner       string
		first, last time.Time
	}
	activity := map[string]*intentActivity{}
	for _, tr := range traces {
		if tr.IntentID == "" {
			continue
		}
		act := activity[tr.IntentID]
		if act == nil {
			act = &intentActivity{}
			activity[tr.IntentID] = act
		}
		if act.owner == "" && strings.HasPrefix(tr.Role, "worker-") {
			act.owner = tr.Role
		}
		if !tr.CreatedAt.IsZero() {
			if act.first.IsZero() || tr.CreatedAt.Before(act.first) {
				act.first = tr.CreatedAt
			}
			if act.last.IsZero() || tr.CreatedAt.After(act.last) {
				act.last = tr.CreatedAt
			}
		}
	}

	// ---- plan lane: the planner's decisions, in the order it made them --
	// Traces arrive newest-first; the whiteboard reads chronologically.
	// Every field is verbatim from the recorded plan trace payload.
	decisions := make([]core.Trace, 0, 16)
	for _, tr := range traces {
		if tr.Role == "planner" && tr.Kind == "plan" {
			decisions = append(decisions, tr)
		}
	}
	// decisionRefs keeps what each decision claims to have created, so the
	// plan lane can link the planner's card to the goal/intent it produced.
	type decisionRef struct {
		id         string
		action     string
		goal       string
		objectives []string
		at         time.Time
	}
	decisionRefs := make([]decisionRef, 0, len(decisions))
	for i := len(decisions) - 1; i >= 0; i-- {
		tr := decisions[i]
		node := surfaceNode{
			ID: "plan:" + tr.ID, Lane: lanePlan, Kind: "decision",
			Label: "decide", CreatedAt: formatSurfaceTime(tr.CreatedAt),
		}
		ref := decisionRef{id: node.ID, at: tr.CreatedAt}
		var payload map[string]any
		_ = json.Unmarshal(tr.Payload, &payload)
		if action, ok := payload["action"].(string); ok && action != "" {
			node.Action = action
			node.Label = action
			ref.action = action
		}
		if reason, ok := payload["reason"].(string); ok {
			node.Reason = reason
		}
		if hint, ok := payload["hint"].(string); ok {
			node.Hint = hint
		}
		if goal, ok := payload["goal"].(string); ok && goal != "" {
			ref.goal = goal
		} else if node.Action == "add_goal" {
			// The riding-goal trace (tracePlanningStep) records the goal
			// title in "detail": one planner turn created the goal and its
			// first attempt together.
			if detail, ok := payload["detail"].(string); ok {
				ref.goal = detail
			}
		}
		if raw, ok := payload["objectives"].([]any); ok {
			node.Objectives = make([]string, 0, len(raw))
			for _, o := range raw {
				if s, ok := o.(string); ok && s != "" {
					node.Objectives = append(node.Objectives, s)
					ref.objectives = append(ref.objectives, s)
				}
			}
		}
		if obj, ok := payload["objective"].(string); ok && obj != "" {
			// Single-intent decisions carry the objective once (the
			// objectives array repeats it); keep one entry either way.
			if len(ref.objectives) == 0 {
				ref.objectives = append(ref.objectives, obj)
			}
		}
		decisionRefs = append(decisionRefs, ref)
		g.Nodes = append(g.Nodes, node)
	}

	// ---- work lane: goals + intents from the exploration graph ----------
	goalIDs := map[string]bool{}
	workIDs := map[string]bool{}
	// Title → creation-time index for plan-provenance matching: a decision
	// links to the node it created (title match, created moments later).
	goalByTitle := map[string][]struct {
		id string
		at time.Time
	}{}
	intentByTitle := map[string][]struct {
		id string
		at time.Time
	}{}
	for _, n := range ov.Nodes {
		switch n.Kind {
		case core.NodeGoal:
			goalIDs[n.ID] = true
			workIDs[n.ID] = true
			goalByTitle[firstNonEmptySurface(n.Title, "Goal")] = append(goalByTitle[firstNonEmptySurface(n.Title, "Goal")], struct {
				id string
				at time.Time
			}{n.ID, n.CreatedAt})
			g.Nodes = append(g.Nodes, surfaceNode{
				ID: n.ID, Lane: laneWork, Kind: "goal",
				Label: firstNonEmptySurface(n.Title, "Goal"), Detail: n.Body, State: n.Status,
				CreatedBy: n.CreatedBy, CreatedAt: formatSurfaceTime(n.CreatedAt),
			})
		case core.NodeIntent:
			workIDs[n.ID] = true
			intentByTitle[firstNonEmptySurface(n.Title, "Intent")] = append(intentByTitle[firstNonEmptySurface(n.Title, "Intent")], struct {
				id string
				at time.Time
			}{n.ID, n.CreatedAt})
			node := surfaceNode{
				ID: n.ID, Lane: laneWork, Kind: "intent",
				Label: firstNonEmptySurface(n.Title, "Intent"), Detail: n.Body, State: n.Status,
				CreatedAt: formatSurfaceTime(n.CreatedAt),
				Refs:      &surfaceRefs{IntentID: n.ID},
			}
			if act := activity[n.ID]; act != nil {
				node.Owner = act.owner
				node.StartedAt = formatSurfaceTime(act.first)
				// A pass is finished only once the queue state is terminal.
				switch n.Status {
				case string(core.IntentDone), string(core.IntentFailed), string(core.IntentDead):
					node.FinishedAt = formatSurfaceTime(act.last)
				}
			}
			g.Nodes = append(g.Nodes, node)
		}
	}
	// Stored exploration edges (spawns/derived_from): provenance only, and
	// only when BOTH endpoints are nodes rendered on this Surface (edges to
	// fact/finding exploration nodes would otherwise be orphaned lines).
	for _, e := range ov.Edges {
		if !workIDs[e.Src] || !workIDs[e.Dst] {
			continue
		}
		kind := edgeSpawns
		if e.Edge == core.EdgeDerivedFrom {
			kind = surfaceEdgeKind(e.Edge)
		}
		g.Edges = append(g.Edges, surfaceEdge{From: e.Src, To: e.Dst, Kind: kind})
	}

	// ---- plan provenance: each decision links to what it created ---------
	// The planner's card is not an island: an add_goal decision connects to
	// the goal it created and an add_intent decision to the intent it
	// queued, so the board reads planner -> goal -> worker -> findings.
	// Matches are by title with the node created moments after the decision
	// (each decision's product is attributed to exactly one decision; the
	// reused-title repeats the dedupe guard already refuses never match).
	usedGoal := map[string]bool{}
	usedIntent := map[string]bool{}
	earliestAfter := func(entries []struct {
		id string
		at time.Time
	}, at time.Time, used map[string]bool) string {
		// The decision's product is created moments AFTER the decision
		// trace; prefer the closest node created at-or-after it, and only
		// fall back to an earlier node when nothing else matches.
		best, bestDelta, bestAfter := "", time.Duration(1<<62), false
		for _, e := range entries {
			if used[e.id] {
				continue
			}
			delta := e.at.Sub(at)
			after := delta >= 0
			if delta < 0 {
				delta = -delta
			}
			if best == "" || (after && !bestAfter) || (after == bestAfter && delta < bestDelta) {
				best, bestDelta, bestAfter = e.id, delta, after
			}
		}
		return best
	}
	for _, d := range decisionRefs {
		switch d.action {
		case "add_goal":
			if id := earliestAfter(goalByTitle[d.goal], d.at, usedGoal); id != "" {
				usedGoal[id] = true
				g.Edges = append(g.Edges, surfaceEdge{From: d.id, To: id, Kind: edgeSpawns})
			}
		case "add_intents", "add_intent":
			for _, obj := range d.objectives {
				if id := earliestAfter(intentByTitle[obj], d.at, usedIntent); id != "" {
					usedIntent[id] = true
					g.Edges = append(g.Edges, surfaceEdge{From: d.id, To: id, Kind: edgeSpawns})
				}
			}
		}
	}

	// ---- assets lane ------------------------------------------------------
	// The asset table is company-scoped (it holds assets from other tasks).
	// Surface only shows the assets THIS task's provenance actually points
	// at: assets a finding landed on (URL match) or coverage recorded as
	// exercised by one of this task's intents. Everything else would be a
	// disconnected card with no line to the campaign.
	assetByID := map[string]core.GraphAsset{}
	for _, a := range ov.Assets {
		assetByID[a.ID] = a
	}
	findingAsset := map[string]string{}
	shownAssets := map[string]bool{}
	for _, f := range findings {
		if aid := matchAsset(assetByID, f.URL); aid != "" {
			findingAsset[f.ID] = aid
			shownAssets[aid] = true
		}
	}
	for _, c := range ov.Coverage {
		if !workIDs[c.LastIntentID] {
			continue
		}
		if _, ok := assetByID[c.AssetID]; ok {
			shownAssets[c.AssetID] = true
		}
	}
	shownAssetNodes := map[string]bool{}
	for _, a := range ov.Assets {
		if !shownAssets[a.ID] {
			continue
		}
		// Only assets with a URL-ish value carry meaning on the Surface.
		if a.Kind != core.AssetEndpoint && a.Kind != core.AssetApp &&
			a.Kind != core.AssetSubdomain && a.Kind != core.AssetRootDomain &&
			a.Kind != core.AssetIP && a.Kind != core.AssetService {
			continue
		}
		shownAssetNodes[a.ID] = true
		g.Nodes = append(g.Nodes, surfaceNode{
			ID: "asset:" + a.ID, Lane: laneAssets, Kind: string(a.Kind),
			Label: firstNonEmptySurface(a.Value, a.Key),
			Refs:  &surfaceRefs{AssetID: a.ID},
		})
	}
	// Coverage provenance: intent → asset (tested cell), only between nodes
	// that exist in the rendered lanes.
	for _, c := range ov.Coverage {
		if !workIDs[c.LastIntentID] || !shownAssetNodes[c.AssetID] {
			continue
		}
		g.Edges = append(g.Edges, surfaceEdge{
			From: c.LastIntentID, To: "asset:" + c.AssetID, Kind: edgeFoundOn,
		})
	}

	// ---- vulnerability lane ----------------------------------------------
	for _, f := range findings {
		remText, remSource := remediation.ResolveFor(
			f.Remediation, f.RemediationSource, f.Module, f.Title, "", f.URL)
		node := surfaceNode{
			ID:                "finding:" + f.ID,
			Lane:              laneVulnerabilities,
			Kind:              "finding",
			Label:             firstNonEmptySurface(f.Title, "Finding"),
			Detail:            f.Description,
			Severity:          string(f.Severity),
			Verdict:           string(f.Verdict),
			Status:            string(f.Status),
			Remediation:       remText,
			RemediationSource: remSource,
			Module:            f.Module,
			CreatedAt:         formatSurfaceTime(f.CreatedAt),
			Refs: &surfaceRefs{
				FindingID: f.ID,
				URL:       f.URL,
				IntentID:  f.IntentID,
			},
		}
		// found_on: the finding's URL resolves to a stored asset (host/app
		// cascade, most specific wins).
		if assetID := findingAsset[f.ID]; assetID != "" && shownAssetNodes[assetID] {
			g.Edges = append(g.Edges, surfaceEdge{
				From: node.ID, To: "asset:" + assetID, Kind: edgeFoundOn,
			})
			node.Refs.AssetID = assetID
		}
		g.Nodes = append(g.Nodes, node)
		// yields: the intent that reported this finding (stored intent_id),
		// only when that intent is a rendered node on this Surface.
		if f.IntentID != "" && workIDs[f.IntentID] {
			g.Edges = append(g.Edges, surfaceEdge{
				From: f.IntentID, To: node.ID, Kind: edgeYields,
			})
		}
		// evidenced_by: one proof node per bound evidence row with traffic,
		// so the Surface links the exchange that proved the finding.
		// Control rows (the benign exchange) label distinctly: the operator
		// must see WHICH exchange is the attack and which is the baseline.
		for _, ev := range evRows[f.ID] {
			if ev.TrafficID == "" {
				continue
			}
			proofID := "proof:" + ev.ID
			label := "proof " + clipID(ev.TrafficID)
			if ev.Control {
				label = "control " + clipID(ev.TrafficID)
			}
			g.Nodes = append(g.Nodes, surfaceNode{
				ID: proofID, Lane: laneVulnerabilities, Kind: "proof",
				Label: label,
				Quote: ev.Quote, VerifyStatus: string(ev.VerifyStatus),
				Refs: &surfaceRefs{FindingID: f.ID, TrafficID: ev.TrafficID, EvidenceID: ev.ID},
			})
			g.Edges = append(g.Edges, surfaceEdge{
				From: node.ID, To: proofID, Kind: edgeEvidencedBy,
			})
		}
	}

	// ---- feedback lines: findings → the plan they fed --------------------
	// The whiteboard's campaign timeline: each plan decision made after new
	// findings arrived drew on those findings (the case file reads every
	// recorded finding - timestamps prove what was in view when the
	// decision happened). One line per fed decision, from the LATEST
	// finding that arrived since the previous decision, into the decision
	// card. The frontend lays waves left-to-right from these moments, so
	// the story reads plan > goal > workers > findings > (fed) next plan.
	if len(decisions) > 0 && len(findings) > 0 {
		chron := make([]evidence.Finding, len(findings))
		copy(chron, findings)
		sort.Slice(chron, func(i, j int) bool { return chron[i].CreatedAt.Before(chron[j].CreatedAt) })
		prev := time.Time{}
		// decisions is newest-first; "since the previous decision" needs
		// them oldest-first.
		for d := len(decisions) - 1; d >= 0; d-- {
			tr := decisions[d]
			if tr.CreatedAt.IsZero() {
				continue
			}
			var fed *evidence.Finding
			for i := range chron {
				// Trace times are stored in microseconds; compare findings
				// at that precision or one can look later than the decision
				// that read it.
				at := chron[i].CreatedAt.Truncate(time.Microsecond)
				if at.After(prev) && !at.After(tr.CreatedAt) {
					fed = &chron[i]
				}
			}
			if fed != nil {
				g.Edges = append(g.Edges, surfaceEdge{
					From: "finding:" + fed.ID, To: "plan:" + tr.ID, Kind: edgeInformed,
				})
			}
			prev = tr.CreatedAt
		}
	}

	// ---- report lane: the story's end -------------------------------------
	// The end-cap renders only once the campaign is terminal: a running
	// campaign has no story end yet, and a pending placeholder read as
	// "report exists" while workers were still mid-pass. A finished
	// campaign shows it pending until the auto-narrative is written (no
	// model configured, feature off - or a campaign that ended without
	// completing, where Generate still works by hand). The state chip
	// carries the honesty; the node never claims more.
	if ov.Task != nil && taskTerminal(ov.Task.Status) {
		state := "pending"
		if narrative {
			state = "written"
		}
		g.Nodes = append(g.Nodes, surfaceNode{
			ID: "report:" + ov.Task.ID, Lane: laneReport, Kind: "report",
			Label: "Report", State: state,
			Detail: "The campaign's narrative: one advisory model pass over the merged case file. Auto-written on completion.",
			Refs:   &surfaceRefs{ScanID: ov.Task.ID},
		})
	}

	g.Counts = map[string]int{
		"goals":         len(goalIDs),
		"assets":        len(shownAssetNodes),
		"findings":      len(findings),
		"verified":      0,
		"with_evidence": 0,
	}
	for _, f := range findings {
		if f.Verdict == evidence.VerdictVerified {
			g.Counts["verified"]++
		}
		if len(evRows[f.ID]) > 0 {
			g.Counts["with_evidence"]++
		}
	}
	return g
}

// taskTerminal reports whether the campaign reached a state that can have a
// story end: only terminal tasks carry the report end-cap on the Surface.
func taskTerminal(s core.TaskStatus) bool {
	switch s {
	case core.TaskDone, core.TaskFailed, core.TaskCancelled, core.TaskDraining:
		return true
	}
	return false
}

// matchAsset resolves a finding URL to the most specific stored asset:
// endpoint → app → service → subdomain → root domain → IP.
func matchAsset(assetByID map[string]core.GraphAsset, rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	norm := func(s string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), "/") }
	target := norm(u)
	// Most specific first.
	priority := map[core.AssetKind]int{
		core.AssetEndpoint: 0, core.AssetApp: 1, core.AssetService: 2,
		core.AssetSubdomain: 3, core.AssetIP: 3, core.AssetRootDomain: 4,
	}
	bestID, bestRank := "", 99
	for _, a := range assetByID {
		key := norm(a.Key)
		if key == "" {
			continue
		}
		if key != target && !strings.HasPrefix(target, key) {
			continue
		}
		rank, ok := priority[a.Kind]
		if !ok {
			continue
		}
		if rank < bestRank || (rank == bestRank && len(key) > len(norm(assetByID[bestID].Key))) {
			bestID, bestRank = a.ID, rank
		}
	}
	return bestID
}

func firstNonEmptySurface(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// formatSurfaceTime renders a stored timestamp for the Surface JSON; zero
// times stay absent rather than rendering a false epoch.
func formatSurfaceTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// clipID shortens an id for a node label.
func clipID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
