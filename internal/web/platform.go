package web

// The engagement-layer routes (governance F): categories, templates,
// per-task labels and relations. Templates prefill task creation; relations
// tie engagements together (child-of / follow-up / related).

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/google/uuid"
)

func (s *Server) registerPlatform(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/categories", s.v2ListCategories)
	mux.HandleFunc("POST /api/v2/categories", s.v2CreateCategory)
	mux.HandleFunc("DELETE /api/v2/categories/{id}", s.v2DeleteCategory)
	mux.HandleFunc("GET /api/v2/templates", s.v2ListTemplates)
	mux.HandleFunc("GET /api/v2/templates/{id}", s.v2GetTemplate)
	mux.HandleFunc("POST /api/v2/templates", s.v2CreateTemplate)
	mux.HandleFunc("PATCH /api/v2/templates/{id}", s.v2UpdateTemplate)
	mux.HandleFunc("DELETE /api/v2/templates/{id}", s.v2DeleteTemplate)
	mux.HandleFunc("GET /api/v2/tasks/{id}/labels", s.v2TaskLabels)
	mux.HandleFunc("PUT /api/v2/tasks/{id}/labels", s.v2SetTaskLabels)
	mux.HandleFunc("GET /api/v2/tasks/{id}/relations", s.v2ListTaskRelations)
	mux.HandleFunc("POST /api/v2/tasks/{id}/relations", s.v2AddTaskRelation)
	mux.HandleFunc("DELETE /api/v2/tasks/{id}/relations", s.v2DeleteTaskRelation)
}

func (s *Server) platform() storage.TaskPlatformStore {
	if s.V2 == nil {
		return nil
	}
	return s.V2.Platform
}

func (s *Server) v2ListCategories(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	out, err := st.ListCategories(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if out == nil {
		out = []storage.Category{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) v2CreateCategory(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b struct{ Name, Color string }
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	c, err := st.CreateCategory(r.Context(), b.Name, b.Color)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) v2DeleteCategory(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.DeleteCategory(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, storage.ErrPlatformNotFound) {
			writeErr(w, http.StatusNotFound, "category not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2ListTemplates(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	out, err := st.ListTemplates(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if out == nil {
		out = []storage.Template{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) v2GetTemplate(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	t, err := st.GetTemplate(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, storage.ErrPlatformNotFound) {
			writeErr(w, http.StatusNotFound, "template not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) v2CreateTemplate(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var t storage.Template
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	created, err := st.CreateTemplate(r.Context(), &t)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) v2UpdateTemplate(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var t storage.Template
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := st.UpdateTemplate(r.Context(), r.PathValue("id"), &t); err != nil {
		if errors.Is(err, storage.ErrPlatformNotFound) {
			writeErr(w, http.StatusNotFound, "template not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2DeleteTemplate(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.DeleteTemplate(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, storage.ErrPlatformNotFound) {
			writeErr(w, http.StatusNotFound, "template not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// v2TaskLabels reads one task's category/template attachment.
func (s *Server) v2TaskLabels(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	l, err := st.TaskLabels(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// v2SetTaskLabels attaches category/template to a task. Called by the task
// creation flow (the template prefill lands here, not inside the engine).
func (s *Server) v2SetTaskLabels(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b struct {
		CategoryID string `json:"category_id"`
		TemplateID string `json:"template_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, http.StatusBadRequest, "task id must be a UUID")
		return
	}
	if err := st.SetTaskLabels(r.Context(), id, strings.TrimSpace(b.CategoryID), strings.TrimSpace(b.TemplateID)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	l, _ := st.TaskLabels(r.Context(), id)
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) v2ListTaskRelations(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	out, err := st.ListTaskRelations(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if out == nil {
		out = []storage.TaskRelation{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) v2AddTaskRelation(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b struct {
		RelatedTaskID string `json:"related_task_id"`
		Relation      string `json:"relation"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(b.RelatedTaskID) == "" {
		writeErr(w, http.StatusBadRequest, "related_task_id required")
		return
	}
	if err := st.AddTaskRelation(r.Context(), r.PathValue("id"), b.RelatedTaskID, b.Relation); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, _ := st.ListTaskRelations(r.Context(), r.PathValue("id"))
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) v2DeleteTaskRelation(w http.ResponseWriter, r *http.Request) {
	st := s.platform()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	q := r.URL.Query()
	if err := st.DeleteTaskRelation(r.Context(), r.PathValue("id"), q.Get("related"), q.Get("relation")); err != nil {
		if errors.Is(err, storage.ErrPlatformNotFound) {
			writeErr(w, http.StatusNotFound, "relation not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
