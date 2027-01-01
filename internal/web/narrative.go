package web

// AI report-narrative endpoints (the report generator's model pass).
// Generation is one synchronous model call over the scan's case file - the
// findings the autonomous engine, the chat drafts and the v1 modules all
// wrote - and the result stores in the scan metadata so every report
// format (md/html/pdf/docx) renders it without regenerating. Advisory
// text only: it never changes a verdict, a severity or a confidence.

import (
	"context"
	"errors"
	"net/http"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// generateScanNarrative runs the advisory report-narrative pass for one scan
// and stores the result on the scan. Both the HTTP endpoint and the chat
// report tool call this same helper, so the two paths cannot drift: the
// evidence store is merged, the feature gate applies, and the narrative is
// labelled advisory either way.
func (s *Server) generateScanNarrative(ctx context.Context, scanID string) (*core.AINarrative, error) {
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, &analysisError{http.StatusNotFound, "scan not found"}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if client == nil {
		return nil, &analysisError{http.StatusConflict, noAIConfigured}
	}
	if !chain && !cfg.Features.Report {
		return nil, &analysisError{http.StatusConflict, "the report narrative pass is off - enable it under Settings → Local AI → What it may do"}
	}
	var a *analyst.Analyzer
	if chain {
		a, err = analyst.New(s.Store, client, cfg)
	} else {
		a, err = analyst.NewFromConfig(s.Store, cfg)
	}
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	// The narrative covers BOTH sources: the classic findings table and
	// the v2 campaign's evidence store (nil-safe - v1-only installs pass
	// no evidence store and the narrative renders from the table).
	if deps := s.v2(); deps != nil {
		a.Evidence = deps.Evidence
		a.Graph = deps.Graph
	}
	narr, err := a.Narrative(ctx, scanID)
	if err != nil {
		return nil, &analysisError{http.StatusBadGateway, err.Error()}
	}
	return narr, nil
}

// postScanNarrative handles POST /api/scans/{id}/report/narrative.
func (s *Server) postScanNarrative(w http.ResponseWriter, r *http.Request) {
	narr, err := s.generateScanNarrative(r.Context(), r.PathValue("id"))
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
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
