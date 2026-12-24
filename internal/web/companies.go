package web

// Companies route (gap-closure G5, inventory 191-192): the read-only
// company grouping for the console's account footer. Companies are a P1
// concept - one operator account groups assets and tasks under them; the
// switcher stays read-only until per-company workspaces land.

import (
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func (s *Server) registerCompanies(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/companies", s.v2ListCompanies)
}

func (s *Server) v2ListCompanies(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	companies, err := deps.Graph.Store().ListCompanies(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if companies == nil {
		companies = []core.Company{}
	}
	writeJSON(w, http.StatusOK, companies)
}
