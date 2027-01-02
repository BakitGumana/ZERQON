package web

// Console-wide traffic surface (gap-closure G1.2): the operator's view over
// everything the engine captured, not just one task. The per-task slice
// stays at GET /api/v2/tasks/{id}/traffic.

import (
	"net/http"
	"strconv"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// bodyCap caps each raw body rendered to the console: blobs can carry whole
// page downloads; the detail pane only needs the head.
const bodyCap = 64 * 1024

func (s *Server) registerTraffic(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/traffic", s.v2TrafficQuery)
	mux.HandleFunc("GET /api/v2/traffic/{id}/body", s.v2TrafficBody)
}

// v2TrafficQuery lists captured exchanges, newest first, with optional
// method / url-substring / task filters (query params limit, method, q,
// task_id).
func (s *Server) v2TrafficQuery(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = 200
	}
	rows, err := deps.Traffic.Query(r.Context(), traffic.QueryFilter{
		TaskID:      q.Get("task_id"),
		Method:      q.Get("method"),
		URLContains: q.Get("q"),
		Limit:       limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []traffic.Record{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// v2TrafficBody returns one exchange's raw wire-format bodies (truncated)
// for the detail pane.
func (s *Server) v2TrafficBody(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	rec, rawReq, rawResp, err := deps.Traffic.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == traffic.ErrNotFound {
			writeErr(w, http.StatusNotFound, "traffic record not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":             rec.ID,
		"task_id":        rec.TaskID,
		"method":         rec.Method,
		"url":            rec.URL,
		"final_url":      rec.FinalURL,
		"status":         rec.Status,
		"duration_ms":    rec.DurationMS,
		"request":        string(truncate(rawReq, bodyCap)),
		"response":       string(truncate(rawResp, bodyCap)),
		"request_bytes":  len(rawReq),
		"response_bytes": len(rawResp),
		"truncated":      len(rawReq) > bodyCap || len(rawResp) > bodyCap,
	})
}

func truncate(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}
