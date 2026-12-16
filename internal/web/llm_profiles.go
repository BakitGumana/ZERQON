package web

// LLM profile registry routes (gap-closure G2.1): named provider endpoints
// with a priority chain, an active star and live health probes. API keys are
// sealed at rest and never leave the server — GET responses carry only the
// masked hint.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/IloveSinigang666/zerqon/internal/llmpool"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func (s *Server) llmProfiles() storage.LLMProfileStore {
	if s.V2 == nil {
		return nil
	}
	return s.V2.LLM
}

func (s *Server) registerLLMProfiles(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/llm/profiles", s.v2ListLLMProfiles)
	mux.HandleFunc("POST /api/v2/llm/profiles", s.v2CreateLLMProfile)
	mux.HandleFunc("PATCH /api/v2/llm/profiles/{id}", s.v2UpdateLLMProfile)
	mux.HandleFunc("DELETE /api/v2/llm/profiles/{id}", s.v2DeleteLLMProfile)
	mux.HandleFunc("POST /api/v2/llm/profiles/{id}/activate", s.v2ActivateLLMProfile)
	mux.HandleFunc("GET /api/v2/llm/health", s.v2LLMHealth)
	mux.HandleFunc("GET /api/v2/llm/usage", s.v2LLMUsage)
}

type llmProfileBody struct {
	Name     string  `json:"name"`
	Format   string  `json:"format"`
	BaseURL  string  `json:"base_url"`
	Model    string  `json:"model"`
	APIKey   *string `json:"api_key,omitempty"`
	Priority *int    `json:"priority,omitempty"`
	RateRPM  *int    `json:"rate_rpm,omitempty"`
}

func (s *Server) v2ListLLMProfiles(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	profiles, err := st.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if profiles == nil {
		profiles = []storage.LLMProfile{}
	}
	writeJSON(w, http.StatusOK, profiles)
}

func (s *Server) v2CreateLLMProfile(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b llmProfileBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	pr := &storage.LLMProfile{Name: b.Name, Format: b.Format, BaseURL: b.BaseURL, Model: b.Model}
	if b.Priority != nil {
		pr.Priority = *b.Priority
	}
	if b.RateRPM != nil {
		pr.RateRPM = *b.RateRPM
	}
	key := ""
	if b.APIKey != nil {
		key = *b.APIKey
	}
	if err := st.Create(r.Context(), pr, key); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, pr)
}

func (s *Server) v2UpdateLLMProfile(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	id := r.PathValue("id")
	existing, err := st.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var cur *storage.LLMProfile
	for i := range existing {
		if existing[i].ID == id {
			cur = &existing[i]
			break
		}
	}
	if cur == nil {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	var b llmProfileBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	pr := *cur
	if b.Name != "" {
		pr.Name = b.Name
	}
	if b.Format != "" {
		pr.Format = b.Format
	}
	if b.BaseURL != "" {
		pr.BaseURL = b.BaseURL
	}
	if b.Model != "" {
		pr.Model = b.Model
	}
	if b.Priority != nil {
		pr.Priority = *b.Priority
	}
	if b.RateRPM != nil {
		pr.RateRPM = *b.RateRPM
	}
	if err := st.Update(r.Context(), &pr, b.APIKey); err != nil {
		if err.Error() == "not found" {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pr)
}

func (s *Server) v2DeleteLLMProfile(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.Delete(r.Context(), r.PathValue("id")); err != nil {
		if err.Error() == "not found" {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2ActivateLLMProfile(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.SetActive(r.Context(), r.PathValue("id")); err != nil {
		if err.Error() == "not found" {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// poolFromProfiles builds the provider chain from the registry, unsealing
// keys engine-side. Profiles without keys (ollama) pass through.
func poolFromProfiles(ctx context.Context, st storage.LLMProfileStore) (*llmpool.Pool, error) {
	profiles, err := st.List(ctx)
	if err != nil {
		return nil, err
	}
	chain := make([]llmpool.Profile, 0, len(profiles))
	for _, p := range profiles {
		lp := llmpool.Profile{
			ID: p.ID, Name: p.Name, Format: llmpool.Format(p.Format),
			BaseURL: p.BaseURL, Model: p.Model, Priority: p.Priority,
			Active: p.Active,
		}
		if p.Format != storage.LLMFormatOllama {
			key, err := st.APIKey(ctx, p.ID)
			if err != nil {
				return nil, errors.New("api key unavailable for " + p.Name + " (sealed without key?)")
			}
			lp.APIKey = key
		}
		chain = append(chain, lp)
	}
	if len(chain) == 0 {
		return nil, llmpool.ErrNoProvider
	}
	return llmpool.New(chain), nil
}

// v2LLMHealth probes every registered profile (llmpool health checks).
func (s *Server) v2LLMHealth(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	pool, err := poolFromProfiles(r.Context(), st)
	if err != nil {
		writeJSON(w, http.StatusOK, []llmpool.Health{})
		return
	}
	writeJSON(w, http.StatusOK, pool.Health(r.Context()))
}

// v2LLMUsage returns the recent ledger rows (engine.llm_usage).
func (s *Server) v2LLMUsage(w http.ResponseWriter, r *http.Request) {
	st := s.llmProfiles()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	rows, err := st.RecentUsage(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []storage.LLMUsageRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}
