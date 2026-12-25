package web

// AI report-narrative endpoints (the report generator's model pass).
// Generation is one synchronous model call over the scan's case file - the
// findings the autonomous engine, the chat drafts and the v1 modules all
// wrote - and the result stores in the scan metadata so every report
// format (md/html/pdf/docx) renders it without regenerating. Advisory
// text only: it never changes a verdict, a severity or a confidence.

import (
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// postScanNarrative handles POST /api/scans/{id}/report/narrative.
func (s *Server) postScanNarrative(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scan == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if client == nil {
		writeErr(w, http.StatusConflict, noAIConfigured)
		return
	}
	if !chain && !cfg.Features.Report {
		writeErr(w, http.StatusConflict, "the report narrative pass is off - enable it under Settings → Local AI → What it may do")
		return
	}
	var a *analyst.Analyzer
	if chain {
		a, err = analyst.New(s.Store, client, cfg)
	} else {
		a, err = analyst.NewFromConfig(s.Store, cfg)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// The narrative covers BOTH sources: the classic findings table and
	// the v2 campaign's evidence store (nil-safe - v1-only installs pass
	// no evidence store and the narrative renders from the table).
	if deps := s.v2(); deps != nil {
		a.Evidence = deps.Evidence
	}
	narr, err := a.Narrative(r.Context(), scanID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, narr)
}

// getScanNarrative handles GET /api/scans/{id}/report/narrative. A nil
// narrative is a normal "not generated yet" response, not an error.
func (s *Server) getScanNarrative(w http.ResponseWriter, r *http.Request) {
	narr, err := s.Store.GetScanNarrative(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"narrative": narr})
}

// deleteScanNarrative handles DELETE /api/scans/{id}/report/narrative.
func (s *Server) deleteScanNarrative(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scan == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	if err := s.Store.DeleteScanNarrative(scanID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"scan_id": scanID, "status": "cleared"})
}
