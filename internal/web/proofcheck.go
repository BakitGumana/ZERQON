package web

// The proof checker's web wiring: an advisory model pass over a finished
// campaign's findings that judges how well each finding's proof holds up and
// writes one advisory note per finding. It reads the same advisory client as
// the narrative, is gated behind the post-scan review feature, and never
// changes a verdict, a severity or a status.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// autoProofCheck runs the advisory proof check for one campaign off the run's
// critical path. Silently off when no AI is configured or the review feature
// is disabled; it never blocks or fails the run.
func (s *Server) autoProofCheck(scanID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := s.runProofCheck(ctx, scanID); err != nil {
		log.Printf("web: auto proof check %s: %v", scanID, err)
	}
}

// runProofCheck builds the advisory analyzer over the v2 evidence store and
// runs ProofReview. Both the completion hook and the manual endpoint call it,
// so the two paths cannot drift. Returns a conflict error when the review
// feature is off, so the manual endpoint can tell the operator why.
func (s *Server) runProofCheck(ctx context.Context, scanID string) (*analyst.ProofResult, error) {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil {
		return nil, &analysisError{http.StatusConflict, "proof checking needs the autonomous engine (PostgreSQL)"}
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
	// Reuse the post-scan review gate: the proof check IS a finding review.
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
	res, rerr := a.ProofReview(ctx, scanID)
	if rerr != nil {
		return nil, &analysisError{http.StatusBadGateway, rerr.Error()}
	}
	return res, nil
}

// registerProofCheck wires the manual trigger: POST re-runs the advisory
// proof check for one scan (the campaign runs it automatically on completion).
func (s *Server) registerProofCheck(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/scans/{id}/proof-check", s.postProofCheck)
}

func (s *Server) postProofCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := s.runProofCheck(ctx, r.PathValue("id"))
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
