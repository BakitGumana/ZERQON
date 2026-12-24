package web

// Payload-draft endpoint (phase 5). One model call, synchronous and
// timeout-bounded; the draft is returned to the console review modal and
// is never stored. Nothing here sends anything - the Repeater's Send button
// is the only path to the network.

import (
	"errors"
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// postSuggestPayload handles POST /api/findings/{id}/suggest-payload.
func (s *Server) postSuggestPayload(w http.ResponseWriter, r *http.Request) {
	findingID := r.PathValue("id")
	f, err := s.Store.GetFinding(findingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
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
	if !chain && !cfg.Features.Payloads {
		writeErr(w, http.StatusConflict, "payload suggestions are off - enable them under Settings → Local AI → What it may do")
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
	draft, err := a.SuggestPayload(r.Context(), findingID)
	if err != nil {
		if errors.Is(err, analyst.ErrOutOfScope) || errors.Is(err, analyst.ErrInvalidDraft) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, draft)
}
