package web

// The rewrite-rule CRUD (governance D3/D4): operator-only replay tampering.
// Rules are created disabled; enabling is the explicit second action. No
// agent-facing surface exists — the pipeline's untrusted frame never sees
// this API, and the workers only receive the ENABLED rules as data.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func jsonNewDecoder(r *http.Request) *json.Decoder {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
}

func (s *Server) registerRewrites(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/rewrites", s.v2ListRewrites)
	mux.HandleFunc("POST /api/v2/rewrites", s.v2CreateRewrite)
	mux.HandleFunc("PATCH /api/v2/rewrites/{id}", s.v2UpdateRewrite)
	mux.HandleFunc("DELETE /api/v2/rewrites/{id}", s.v2DeleteRewrite)
}

func (s *Server) rewriteStore() storage.RewriteStore {
	if s.V2 == nil {
		return nil
	}
	return s.V2.Rewrites
}

func (s *Server) v2ListRewrites(w http.ResponseWriter, r *http.Request) {
	st := s.rewriteStore()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	rules, err := st.ListRewrites(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []traffic.RewriteRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) v2CreateRewrite(w http.ResponseWriter, r *http.Request) {
	st := s.rewriteStore()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var rule traffic.RewriteRule
	if err := jsonNewDecoder(r).Decode(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	created, err := st.CreateRewrite(r.Context(), &rule)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) v2UpdateRewrite(w http.ResponseWriter, r *http.Request) {
	st := s.rewriteStore()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var rule traffic.RewriteRule
	if err := jsonNewDecoder(r).Decode(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := st.UpdateRewrite(r.Context(), r.PathValue("id"), &rule); err != nil {
		if errors.Is(err, storage.ErrRewriteNotFound) || strings.Contains(err.Error(), "not found") {
			writeErr(w, http.StatusNotFound, "rewrite rule not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2DeleteRewrite(w http.ResponseWriter, r *http.Request) {
	st := s.rewriteStore()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.DeleteRewrite(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, storage.ErrRewriteNotFound) || strings.Contains(err.Error(), "not found") {
			writeErr(w, http.StatusNotFound, "rewrite rule not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
