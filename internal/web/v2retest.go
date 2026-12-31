package web

// The retest route (B4): re-run a v2 finding's own captured exchange and
// apply the honest lifecycle (still_reproducible | fixed | cannot_confirm).
// The check is the finding's OWN evidence: the verbatim request re-sent, the
// verbatim quote re-checked against the NEW response.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
)

func (s *Server) registerV2Retest(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/findings/{id}/retest", s.v2RetestFinding)
}

func (s *Server) v2RetestFinding(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil || deps.Traffic == nil {
		s.v2Unavailable(w)
		return
	}
	findingID := strings.TrimSpace(r.PathValue("id"))
	if findingID == "" {
		writeErr(w, http.StatusBadRequest, "finding id required")
		return
	}
	v := evidence.NewVerifier(deps.Evidence, deps.Traffic, deps.Graph)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	outcome, reason, err := v.RetestFinding(ctx, findingID)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// Read back the finding so the operator sees the post-retest state.
	f, ferr := deps.Evidence.GetFinding(ctx, findingID)
	if ferr != nil {
		writeJSON(w, http.StatusOK, map[string]string{"outcome": string(outcome), "reason": reason})
		return
	}
	body := map[string]any{
		"outcome": string(outcome),
		"reason":  reason,
		"finding": f,
	}
	// Retest advisor: only an inconclusive result needs human guidance, and
	// only when AI is configured. Best-effort - advice never blocks or fails
	// the retest, and the program's outcome is already decided above.
	if outcome == evidence.RetestCannotConfirm {
		if advice := s.retestAdvice(ctx, findingID, reason); advice != nil {
			body["advice"] = advice
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// retestAdvice runs the advisory retest advisor for an inconclusive retest.
// It returns nil when AI is off, the review feature is disabled, or the model
// fails - the caller then simply omits the advice.
func (s *Server) retestAdvice(ctx context.Context, findingID, reason string) *analyst.RetestAdvice {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil {
		return nil
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil || client == nil {
		return nil
	}
	if !chain && !cfg.Features.Triage {
		return nil
	}
	f, err := deps.Evidence.GetFinding(ctx, findingID)
	if err != nil {
		return nil
	}
	rows, err := deps.Evidence.ListEvidence(ctx, findingID)
	if err != nil {
		return nil
	}
	var a *analyst.Analyzer
	if chain {
		a, err = analyst.New(s.Store, client, cfg)
	} else {
		a, err = analyst.NewFromConfig(s.Store, cfg)
	}
	if err != nil {
		return nil
	}
	a.Evidence = deps.Evidence
	advCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	advice, err := a.AdviseRetest(advCtx, f, rows, reason)
	if err != nil {
		return nil
	}
	return advice
}
