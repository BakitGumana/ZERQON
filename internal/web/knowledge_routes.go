package web

// Knowledge read routes (autonomous v2): the canonical assessment graph -
// attempts, evidence, findings, hypotheses, derived coverage and open gaps -
// served read-only to the console. The knowledge.Service owns every write;
// campaigns record their attempts here, and this surface is how the console
// shows what the chassis actually observed (as opposed to what a model
// claimed).

import (
	"errors"
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

func (s *Server) registerKnowledgeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/tasks/{id}/knowledge", s.v2Knowledge)
	mux.HandleFunc("GET /api/v2/tasks/{id}/knowledge/gaps", s.v2KnowledgeGaps)
	mux.HandleFunc("GET /api/v2/tasks/{id}/knowledge/history", s.v2KnowledgeHistory)
}

// v2Knowledge returns the task's canonical assessment graph snapshot:
// entities, relations, evidence, hypotheses, findings, coverage cells,
// attempts and goals, plus the ordered change feed (bounded by ?limit).
func (s *Server) v2Knowledge(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	if deps.Knowledge == nil {
		writeErr(w, http.StatusServiceUnavailable, "knowledge graph unavailable (PostgreSQL required)")
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	snap, err := deps.Knowledge.Snapshot(ctx, id)
	if err != nil {
		if errors.Is(err, knowledge.ErrNotFound) {
			// The campaign has not recorded anything (yet): an empty graph,
			// not an error - the console renders a not-started campaign.
			writeJSON(w, http.StatusOK, map[string]any{
				"campaign_id": id, "entities": []any{}, "relations": []any{},
				"evidence": []any{}, "hypotheses": []any{}, "findings": []any{},
				"coverage": []any{}, "attempts": []any{}, "goals": []any{},
				"changes": []any{}, "seq": 0,
			})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The change feed rides along so the timeline view needs one request;
	// it is bounded because a long campaign accumulates a lot of history.
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	changes := []knowledge.Change{}
	if st, serr := deps.Knowledge.State(ctx, id); serr == nil && len(st.Changes) > 0 {
		if limit > len(st.Changes) {
			limit = len(st.Changes)
		}
		changes = st.Changes[len(st.Changes)-limit:]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"campaign_id": snap.CampaignID,
		"company_id":  snap.CompanyID,
		"target":      snap.Target,
		"task_goal":   snap.TaskGoal,
		"seq":         snap.Seq,
		"entities":    snap.Entities,
		"relations":   snap.Relations,
		"evidence":    snap.Evidence,
		"hypotheses":  snap.Hypotheses,
		"findings":    snap.Findings,
		"coverage":    snap.Coverage,
		"attempts":    snap.Attempts,
		"goals":       snap.Goals,
		"changes":     changes,
	})
}

// v2KnowledgeGaps returns the campaign's unresolved work: coverage cells
// that are inconclusive, blocked or simply untested, open hypotheses and
// the cells awaiting evidence policy. This is the honest "what is left"
// view - errors never close a cell.
func (s *Server) v2KnowledgeGaps(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	if deps.Knowledge == nil {
		writeErr(w, http.StatusServiceUnavailable, "knowledge graph unavailable (PostgreSQL required)")
		return
	}
	id := r.PathValue("id")
	gaps, err := deps.Knowledge.Gaps(r.Context(), id)
	if err != nil {
		if errors.Is(err, knowledge.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"coverage": []any{}, "open_hypotheses": []any{}, "awaiting_evidence": []any{}})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if gaps.Coverage == nil {
		gaps.Coverage = []knowledge.CoverageCell{}
	}
	if gaps.OpenHypotheses == nil {
		gaps.OpenHypotheses = []knowledge.Hypothesis{}
	}
	if gaps.AwaitingEvidence == nil {
		gaps.AwaitingEvidence = []knowledge.CoverageCell{}
	}
	writeJSON(w, http.StatusOK, gaps)
}

// v2KnowledgeHistory returns terminal attempts from EARLIER campaigns in
// the same company scope: what was already tried, how it ended, and what
// it produced. Read-only decision context - prior observations are never
// current evidence, and the endpoint refuses to guess a scope: no company,
// no history.
func (s *Server) v2KnowledgeHistory(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	if deps.Knowledge == nil {
		writeErr(w, http.StatusServiceUnavailable, "knowledge graph unavailable (PostgreSQL required)")
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	// The company scope comes from the campaign itself; the request may
	// override it only with a non-empty explicit company_id.
	companyID := r.URL.Query().Get("company_id")
	if companyID == "" {
		if snap, err := deps.Knowledge.Snapshot(ctx, id); err == nil {
			companyID = snap.CompanyID
		}
	}
	if companyID == "" {
		writeErr(w, http.StatusBadRequest, "history requires a company scope (the campaign has none)")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 25)
	entries, err := deps.Knowledge.History(ctx, knowledge.HistoryFilter{
		CompanyID: companyID, ExcludeCampaignID: id, Limit: limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []knowledge.HistoryEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"company_id": companyID,
		"entries":    entries,
	})
}
