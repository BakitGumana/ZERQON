package web

// Graph read routes (gap-closure G3): the task-local exploration graph and
// the per-task coverage ledger, shaped for the console's canvas view. The
// graph.Service owns every write; these endpoints are read-only.

import (
	"errors"
	"net/http"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

func (s *Server) registerGraphRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/tasks/{id}/graph/exploration", s.v2GraphExploration)
	mux.HandleFunc("GET /api/v2/tasks/{id}/graph/coverage", s.v2GraphCoverage)
}

// v2GraphExploration returns the task's exploration graph: goals, nodes
// (kinds goal/intent/fact/finding/hint arrive as goals + nodes), edges
// (spawns/derived_from/yields/proves) and the node→asset anchors.
func (s *Server) v2GraphExploration(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if _, err := deps.Graph.Task(ctx, id); err != nil {
		if errors.Is(err, graph.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	goals, err := deps.Graph.Goals(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodes, err := deps.Graph.Nodes(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	edges, err := deps.Graph.Edges(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	anchors, err := deps.Graph.Store().ListAnchors(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if anchors == nil {
		anchors = map[string][]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"goals":   goals,
		"nodes":   nodes,
		"edges":   edges,
		"anchors": anchors,
	})
}

// coverageRow is one asset joined with its per-task coverage state. Assets
// without a ledger row default to untested — the honest default for a
// program-computed asset the task has not touched.
type coverageRow struct {
	Asset        core.GraphAsset    `json:"asset"`
	State        core.CoverageState `json:"state"`
	LastIntentID string             `json:"last_intent_id,omitempty"`
	UpdatedAt    string             `json:"updated_at,omitempty"`
}

type coverageCounts struct {
	Tested     int `json:"tested"`
	Untested   int `json:"untested"`
	OutOfScope int `json:"out_of_scope"`
}

// v2GraphCoverage returns the task's coverage view: every company asset with
// the state the task's ledger assigns it, plus summary counts.
func (s *Server) v2GraphCoverage(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	task, err := deps.Graph.Task(ctx, id)
	if err != nil {
		if errors.Is(err, graph.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assets, err := deps.Graph.Assets(ctx, task.CompanyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ledger, err := deps.Graph.Coverage(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	states := make(map[string]core.CoverageEntry, len(ledger))
	for _, e := range ledger {
		states[e.AssetID] = e
	}
	rows := make([]coverageRow, 0, len(assets))
	counts := coverageCounts{}
	for _, a := range assets {
		row := coverageRow{Asset: a, State: core.CoverageUntested}
		if e, ok := states[a.ID]; ok {
			row.State = e.State
			row.LastIntentID = e.LastIntentID
			if !e.UpdatedAt.IsZero() {
				row.UpdatedAt = e.UpdatedAt.UTC().Format(time.RFC3339)
			}
		}
		switch row.State {
		case core.CoverageTested:
			counts.Tested++
		case core.CoverageOutOfScope:
			counts.OutOfScope++
		default:
			counts.Untested++
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "counts": counts})
}
