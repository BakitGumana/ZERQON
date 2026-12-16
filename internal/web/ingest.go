package web

// The exchange ingest route (governance D1): the operator's browser
// extension posts captured exchanges here; they land in the same traffic
// store the HAR import, evidence binder and replay read. Authenticated
// sessions arrive without a login flow - browse the app with the extension
// on, then replay or bind evidence from the console.

import (
	"encoding/json"
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

type ingestBody struct {
	TaskID    string             `json:"task_id,omitempty"`
	Exchanges []traffic.Exchange `json:"exchanges"`
}

func (s *Server) registerIngest(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/traffic/ingest", s.trafficIngest)
}

func (s *Server) trafficIngest(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Traffic == nil {
		s.v2Unavailable(w)
		return
	}
	var body ingestBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, traffic.MaxIngestRequestBytes)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	res, err := traffic.ImportExchanges(r.Context(), deps.Traffic, body.TaskID, body.Exchanges)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
