package web

// Next-step planner endpoints (phase 4). Generation is one model call,
// synchronous and timeout-bounded; the plan is stored in the scan metadata
// and is advisory text only - nothing in it can be executed by the console.

import (
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// postScanPlan handles POST /api/scans/{id}/plan.
func (s *Server) postScanPlan(w http.ResponseWriter, r *http.Request) {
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
	if !chain && !cfg.Features.Plan {
		writeErr(w, http.StatusConflict, "the next-step planner is off - enable it under Settings → Local AI → What it may do")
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
	plan, err := a.Plan(r.Context(), scanID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// getScanPlan handles GET /api/scans/{id}/plan. A nil plan is a normal
// "not planned yet" response, not an error.
func (s *Server) getScanPlan(w http.ResponseWriter, r *http.Request) {
	plan, err := s.Store.GetScanPlan(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": plan})
}

// deleteScanPlan handles DELETE /api/scans/{id}/plan.
func (s *Server) deleteScanPlan(w http.ResponseWriter, r *http.Request) {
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
	if err := s.Store.DeleteScanPlan(scanID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"scan_id": scanID, "status": "cleared"})
}
