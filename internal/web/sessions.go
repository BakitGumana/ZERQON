package web

// Saved sessions (reference parity): captured logins persist encrypted at rest
// and hand off to every tier that sends authenticated requests. The listing
// is redacted; the secret bytes leave the store only through an explicit
// fetch that a run consumes. Endpoints ride the hardened middleware
// (Origin + token) like everything else.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/auth"
)

// sessionStore lazily opens the machine-local sealed session store. Tests
// inject auth.NewSessionStore over a temp dir through the Sessions field.
func (s *Server) sessionStore() *auth.SessionStore {
	s.sessionsOnce.Do(func() {
		if s.Sessions != nil {
			return
		}
		base, err := os.UserConfigDir()
		if err != nil {
			base = "."
		}
		st, err := auth.NewSessionStore(filepath.Join(base, "zerqon", "sessions"), auth.DefaultKeysDir())
		if err == nil {
			s.Sessions = st
		}
	})
	return s.Sessions
}

func (s *Server) registerSessions(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sessions", s.listSessions)
	mux.HandleFunc("POST /api/sessions", s.saveSession)
	mux.HandleFunc("GET /api/sessions/{id}", s.getSession)
	mux.HandleFunc("DELETE /api/sessions/{id}", s.deleteSession)
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	st := s.sessionStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	rows, err := st.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": rows})
}

// saveSession stores a pasted or captured session. Source defaults to
// "manual"; the browser capture flow saves its own records.
func (s *Server) saveSession(w http.ResponseWriter, r *http.Request) {
	st := s.sessionStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	var body auth.SessionRecord
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	rec, err := st.Save(r.Context(), &body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rec.Summary())
}

// getSession returns the FULL record (the operator is about to use it).
func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	st := s.sessionStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	rec, err := st.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	st := s.sessionStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if err := st.Delete(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// applySavedSession fills a run's session fields from a stored record. The
// operator's inline values win: the picker prefills, it never overrides.
// err is non-nil only for a known-but-unreadable id, which the caller turns
// into a 400 - an unknown id falls through as "no session".
func (s *Server) applySavedSession(ctx context.Context, id string) (cookie, bearer string, headers map[string]string, ua string, err error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", "", nil, "", nil
	}
	st := s.sessionStore()
	if st == nil {
		return "", "", nil, "", nil
	}
	rec, err := st.Get(ctx, id)
	if err != nil {
		return "", "", nil, "", err
	}
	return rec.Cookie, rec.Bearer, rec.Headers, rec.UA, nil
}

// saveCapturedSession persists a finished browser capture. Best-effort by
// design: the capture result (header + UA) returns regardless, so a sealed
// store failure never loses the operator's login.
func (s *Server) saveCapturedSession(host, cookieHeader, ua string) (string, *auth.SessionSummary) {
	st := s.sessionStore()
	if st == nil || strings.TrimSpace(cookieHeader) == "" {
		return "", nil
	}
	rec, err := st.Save(context.Background(), &auth.SessionRecord{
		Host:   host,
		Source: auth.SessionSourceBrowser,
		Cookie: cookieHeader,
		UA:     ua,
	})
	if err != nil {
		return "", nil
	}
	summary := rec.Summary()
	return rec.ID, &summary
}
