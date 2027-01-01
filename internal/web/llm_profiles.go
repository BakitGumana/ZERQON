package web

// LLM profile registry routes (gap-closure G2.1): named provider endpoints
// with a priority chain, an active star and live health probes. API keys are
// sealed at rest and never leave the server - GET responses carry only the
// masked hint.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/storage"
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
	mux.HandleFunc("GET /api/v2/llm/profiles/{id}/models", s.v2LLMProfileModels)
	mux.HandleFunc("POST /api/v2/llm/profiles/{id}/probe", s.v2LLMProfileProbe)
	mux.HandleFunc("POST /api/v2/llm/profiles/test", s.v2LLMProfileTest)
	mux.HandleFunc("GET /api/v2/llm/health", s.v2LLMHealth)
	mux.HandleFunc("GET /api/v2/llm/usage", s.v2LLMUsage)
}

// poolProfile converts one stored profile to its wire form with the key
// unsealed engine-side. Profiles without keys (ollama) pass through.
func poolProfile(ctx context.Context, st storage.LLMProfileStore, p storage.LLMProfile) (llmpool.Profile, error) {
	lp := llmpool.Profile{
		ID: p.ID, Name: p.Name, Format: llmpool.Format(p.Format),
		BaseURL: p.BaseURL, Model: p.Model, Priority: p.Priority,
		Active: p.Active, RateRPM: p.RateRPM, MaxTokens: p.MaxTokens,
	}
	if p.Format != storage.LLMFormatOllama {
		key, err := st.APIKey(ctx, p.ID)
		if err != nil {
			return lp, errors.New("api key unavailable for " + p.Name + " (sealed without key?)")
		}
		lp.APIKey = key
	}
	return lp, nil
}

// findStoredProfile locates one profile row by id.
func findStoredProfile(profiles []storage.LLMProfile, id string) *storage.LLMProfile {
	for i := range profiles {
		if profiles[i].ID == id {
			return &profiles[i]
		}
	}
	return nil
}

type llmProfileBody struct {
	Name      string  `json:"name"`
	Format    string  `json:"format"`
	BaseURL   string  `json:"base_url"`
	Model     string  `json:"model"`
	APIKey    *string `json:"api_key,omitempty"`
	Priority  *int    `json:"priority,omitempty"`
	RateRPM   *int    `json:"rate_rpm,omitempty"`
	MaxTokens *int    `json:"max_tokens,omitempty"`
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
	if b.MaxTokens != nil {
		pr.MaxTokens = *b.MaxTokens
	}
	key := ""
	if b.APIKey != nil {
		key = *b.APIKey
	}
	if err := st.Create(r.Context(), pr, key); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// The first profile becomes the active star: a fresh install that adds
	// one provider expects it to run, not to hunt for the star toggle.
	if list, err := st.List(r.Context()); err == nil && len(list) == 1 {
		_ = st.SetActive(r.Context(), pr.ID)
		if updated, err := st.List(r.Context()); err == nil {
			for i := range updated {
				if updated[i].ID == pr.ID {
					*pr = updated[i]
				}
			}
		}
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
	if b.MaxTokens != nil {
		// 0 explicitly clears the override back to the caller's cap.
		pr.MaxTokens = *b.MaxTokens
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
// keys engine-side. Profiles without keys (ollama) pass through. One profile
// with an unreadable key is skipped (logged) instead of killing the whole
// chain: failover is the point of the registry.
func poolFromProfiles(ctx context.Context, st storage.LLMProfileStore) (*llmpool.Pool, error) {
	// The shared builder (Phase 4.4): the console, the CLI engine and any
	// future llm.ChatClient consumer ride the same failover chain.
	return llmpool.FromProfileStore(ctx, st)
}

// v2LLMProfileModels lists the model ids one stored profile's provider
// serves (the edit form's model picker). The key is unsealed server-side
// and never leaves the process.
func (s *Server) v2LLMProfileModels(w http.ResponseWriter, r *http.Request) {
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
	p := findStoredProfile(profiles, r.PathValue("id"))
	if p == nil {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	lp, err := poolProfile(r.Context(), st, *p)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	models, err := llmpool.ListModels(r.Context(), lp)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if models == nil {
		models = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

// v2LLMProfileProbe runs the end-to-end probe for one stored profile.
func (s *Server) v2LLMProfileProbe(w http.ResponseWriter, r *http.Request) {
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
	p := findStoredProfile(profiles, r.PathValue("id"))
	if p == nil {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	lp, err := poolProfile(r.Context(), st, *p)
	if err != nil {
		writeJSON(w, http.StatusOK, llmpool.ProbeResult{OK: false, Error: err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, llmpool.FullProbe(ctx, lp))
}

// llmProfileTestBody is the draft probe: fields not saved yet, the key is
// used in memory only (never stored, never logged).
type llmProfileTestBody struct {
	ID      string `json:"id"`
	Format  string `json:"format"`
	BaseURL string `json:"base_url"`
	Model   string `json:"model"`
	APIKey  string `json:"api_key"`
}

// v2LLMProfileTest probes an unsaved draft so the operator can Test before
// Save. The posted key is never persisted.
func (s *Server) v2LLMProfileTest(w http.ResponseWriter, r *http.Request) {
	var b llmProfileTestBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	b.Format = strings.TrimSpace(b.Format)
	b.Model = strings.TrimSpace(b.Model)
	b.BaseURL = strings.TrimRight(strings.TrimSpace(b.BaseURL), "/")
	switch b.Format {
	case storage.LLMFormatAnthropic, storage.LLMFormatOpenAI, storage.LLMFormatOpenAIResponses, storage.LLMFormatOllama:
	default:
		writeErr(w, http.StatusBadRequest, "unknown format (want anthropic|openai|openai-responses|ollama)")
		return
	}
	if b.Model == "" {
		writeErr(w, http.StatusBadRequest, "model is required")
		return
	}
	if b.Format != storage.LLMFormatOllama && b.BaseURL == "" {
		writeErr(w, http.StatusBadRequest, "base_url is required for hosted providers")
		return
	}
	// Editing an existing profile: the key field is blank because saved keys
	// are never sent back. Reuse the stored key for the draft probe unless
	// the operator typed a replacement.
	if b.APIKey == "" && b.Format != storage.LLMFormatOllama && strings.TrimSpace(b.ID) != "" {
		st := s.llmProfiles()
		if st == nil {
			s.v2Unavailable(w)
			return
		}
		key, err := st.APIKey(r.Context(), strings.TrimSpace(b.ID))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "saved api key is unavailable for this profile; enter the key again to test it")
			return
		}
		b.APIKey = key
	}
	lp := llmpool.Profile{Name: "draft", Format: llmpool.Format(b.Format), BaseURL: b.BaseURL, Model: b.Model, APIKey: b.APIKey}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, llmpool.FullProbe(ctx, lp))
}

// v2LLMHealth probes every registered profile individually: a profile whose
// key cannot be unsealed reports its own error instead of the whole list
// coming back empty.
func (s *Server) v2LLMHealth(w http.ResponseWriter, r *http.Request) {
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
	out := make([]llmpool.Health, len(profiles))
	var wg sync.WaitGroup
	for i, p := range profiles {
		wg.Add(1)
		go func(i int, p storage.LLMProfile) {
			defer wg.Done()
			h := llmpool.Health{Profile: p.Name}
			hctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
			defer cancel()
			lp, err := poolProfile(hctx, st, p)
			if err != nil {
				h.Error = err.Error()
				out[i] = h
				return
			}
			if err := llmpool.Probe(hctx, lp); err != nil {
				h.Error = err.Error()
				out[i] = h
				return
			}
			h.OK = true
			out[i] = h
		}(i, p)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, out)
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
