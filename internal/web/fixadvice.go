package web

// The fix advisor's web wiring: an advisory model pass over a finished
// campaign's findings that proposes a defensive remediation for each one and
// writes one advisory note per finding. It reads the same advisory client as
// the proof checker, is gated behind the post-scan review feature, and never
// changes a verdict, a severity or a status, and never marks anything fixed.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// autoFixAdvice runs the advisory fix pass for one campaign off the run's
// critical path. Silently off when no AI is configured or the review feature
// is disabled; it never blocks or fails the run.
func (s *Server) autoFixAdvice(scanID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := s.runFixAdvice(ctx, scanID); err != nil {
		log.Printf("web: auto fix advice %s: %v", scanID, err)
	}
}

// runFixAdvice builds the advisory analyzer over the v2 evidence store and runs
// FixReview. Both the completion hook and the manual endpoint call it, so the
// two paths cannot drift.
func (s *Server) runFixAdvice(ctx context.Context, scanID string) (*analyst.FixResult, error) {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil {
		return nil, &analysisError{http.StatusConflict, "fix advice needs the autonomous engine (PostgreSQL)"}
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
	// Reuse the post-scan review gate: fix advice IS a finding review.
	if !chain && !cfg.Features.Triage {
		return nil, &analysisError{http.StatusConflict, "finding review is off - enable it under Settings → Local AI → What it may do"}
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
	a.Evidence = deps.Evidence
	res, rerr := a.FixReview(ctx, scanID)
	if rerr != nil {
		return nil, &analysisError{http.StatusBadGateway, rerr.Error()}
	}
	return res, nil
}

// registerFixAdvice wires the manual trigger: POST re-runs the advisory fix
// pass for one scan (the campaign runs it automatically on completion).
func (s *Server) registerFixAdvice(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/scans/{id}/fix-advice", s.postFixAdvice)
}

func (s *Server) postFixAdvice(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := s.runFixAdvice(ctx, r.PathValue("id"))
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
