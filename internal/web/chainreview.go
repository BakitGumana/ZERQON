package web

// The attack-chain agent's web wiring: an advisory model pass over a finished
// campaign's findings that looks for breach paths and stores them on the scan.
// It reads the same advisory client as the narrative, is gated behind the
// report feature (it is report content), and never changes a finding.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// autoChain runs the advisory attack-chain pass for one campaign off the
// run's critical path. Silently off when no AI is configured or the report
// feature is disabled; it never blocks or fails the run.
func (s *Server) autoChain(scanID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := s.runChain(ctx, scanID); err != nil {
		log.Printf("web: auto attack-chain %s: %v", scanID, err)
	}
}

// runChain builds the advisory analyzer and runs ChainReview. Both the
// completion hook and the manual endpoint call it.
func (s *Server) runChain(ctx context.Context, scanID string) (*core.AIChain, error) {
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
		return nil, &analysisError{http.StatusConflict, "the report pass is off - enable it under Settings → Local AI → What it may do"}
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
	if deps := s.v2(); deps != nil {
		a.Evidence = deps.Evidence
	}
	res, rerr := a.ChainReview(ctx, scanID)
	if rerr != nil {
		return nil, &analysisError{http.StatusBadGateway, rerr.Error()}
	}
	return res, nil
}

// registerChainReview wires the manual trigger: POST re-runs the advisory
// attack-chain analysis for one scan (the campaign runs it automatically).
func (s *Server) registerChainReview(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/scans/{id}/attack-chain", s.postChainReview)
}

func (s *Server) postChainReview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := s.runChain(ctx, r.PathValue("id"))
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
