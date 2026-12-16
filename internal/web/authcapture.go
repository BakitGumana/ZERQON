package web

// Browser-assisted session capture endpoints (Session 8b): for
// OAuth/SSO-only sites the operator logs in inside a real browser window
// the console opens, and the console harvests the session. All endpoints
// ride the hardened middleware (Origin + token).

import (
	"encoding/json"
	"net/http"
	"strings"

	_ "github.com/IloveSinigang666/zerqon/internal/browserauth"
)

// startCapture opens a headed browser window at the login page.
func (s *Server) startCapture(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target   string `json:"target"`
		LoginURL string `json:"login_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Target) == "" {
		writeErr(w, http.StatusBadRequest, "need target")
		return
	}
	st, err := s.Captures.Start(strings.TrimSpace(body.Target), strings.TrimSpace(body.LoginURL))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, st)
}

// captureStatus reports the live capture state (cookie count ticks up as
// the operator completes the login).
func (s *Server) captureStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Captures.Status())
}

// finishCapture harvests the final cookies and closes the window. The
// capture is also saved into the encrypted session store (source "browser")
// so it can hand off to later runs; the response carries the session id.
func (s *Server) finishCapture(w http.ResponseWriter, r *http.Request) {
	res, st, err := s.Captures.Finish()
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	saved := map[string]any{}
	if id, summary := s.saveCapturedSession(res.Host, res.CookieHeader, res.UA); id != "" {
		saved["session_id"] = id
		saved["session"] = summary
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "status": st, "saved": saved})
}

// abortCapture closes the window and discards everything.
func (s *Server) abortCapture(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Captures.Abort())
}
