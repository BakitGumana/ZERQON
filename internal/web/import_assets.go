package web

// Corpus import route (reference parity): the graph screen accepts a pasted or
// uploaded asset list, previews it without writing (dry run), applies the
// task's containment, and lands the rest in the same graph the planner
// works from.

import (
	"encoding/json"
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// maxCorpusLines bounds one import request.
const maxCorpusLines = 5000

type corpusImportBody struct {
	Assets  []string `json:"assets,omitempty"` // explicit list
	Text    string   `json:"text,omitempty"`   // one per line, # comments
	Contain []string `json:"contain,omitempty"`
	DryRun  bool     `json:"dry_run,omitempty"`
}

func (s *Server) registerCorpusImport(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks/{id}/import-assets", s.v2ImportAssets)
}

func (s *Server) v2ImportAssets(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Graph == nil {
		s.v2Unavailable(w)
		return
	}
	var body corpusImportBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	lines := body.Assets
	if body.Text != "" {
		lines = append(lines, graph.ParseCorpusText(body.Text)...)
	}
	if len(lines) == 0 {
		writeErr(w, http.StatusBadRequest, "need assets (array) or text (one per line)")
		return
	}
	if len(lines) > maxCorpusLines {
		writeErr(w, http.StatusBadRequest, "import exceeds the 5000 line cap")
		return
	}
	// The dedup namespace matches the campaign's own observations (the v2
	// runtime task carries no company), so imports and findings share one set.
	report, err := deps.Graph.ImportCorpus(r.Context(), lines, graph.CorpusOptions{
		TaskID:  r.PathValue("id"),
		Contain: body.Contain,
		DryRun:  body.DryRun,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}
