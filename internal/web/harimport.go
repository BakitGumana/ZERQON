package web

// The HAR import route (governance D1): the operator's browser-captured HAR
// lands in the same traffic store the evidence binder and replay read.

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// harImportBody carries the HAR document inline (the console reads the file
// and posts it; cap enforced by traffic.ImportHAR too, here for a clean 413).
type harImportBody struct {
	TaskID string `json:"task_id,omitempty"`
	HAR    string `json:"har"`
}

func (s *Server) registerHARImport(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/traffic/import", s.trafficImportHAR)
}

func (s *Server) trafficImportHAR(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Traffic == nil {
		s.v2Unavailable(w)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 25<<20))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "import body too large (25 MiB cap)")
		return
	}
	var b harImportBody
	if err := json.Unmarshal(body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(b.HAR) == "" {
		writeErr(w, http.StatusBadRequest, "har field required (the HAR 1.2 document text)")
		return
	}
	res, err := traffic.ImportHAR(r.Context(), deps.Traffic, b.TaskID, []byte(b.HAR))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
