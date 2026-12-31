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

	"github.com/BakitGumana/zerqon/internal/evidence"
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
	writeJSON(w, http.StatusOK, map[string]any{
		"outcome": string(outcome),
		"reason":  reason,
		"finding": f,
	})
}
