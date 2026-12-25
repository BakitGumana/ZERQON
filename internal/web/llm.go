package web

// Local-AI endpoints (phase 0). They only manage configuration and probe
// the endpoint; no analysis is triggered here yet. Every route sits behind
// the console's Origin + token middleware like the rest of /api/.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// llmConfigResponse is what GET /api/llm returns: the effective config and
// where it lives on disk.
type llmConfigResponse struct {
	Config llm.Config `json:"config"`
	Path   string     `json:"path"`
}

// aiResolveResponse is what GET /api/ai/resolve returns: the model the AI
// passes will ACTUALLY use for the next run. The LLM profile registry wins
// over the legacy Local AI config - the exact resolution advisoryClient
// applies - so a screen can show the truth instead of guessing from the
// legacy config's Ollama-shaped defaults.
type aiResolveResponse struct {
	// Source is where the model comes from: "profiles" (the LLM screen's
	// registry), "local-config" (llm.json / ZERQON_LLM_* env) or "none".
	Source   string `json:"source"`
	Model    string `json:"model,omitempty"`
	Provider string `json:"provider,omitempty"` // wire format: anthropic|openai|openai-responses|ollama
	Profiles int    `json:"profiles,omitempty"` // chain length when source=profiles
}

// getAIResolve handles GET /api/ai/resolve.
func (s *Server) getAIResolve(w http.ResponseWriter, r *http.Request) {
	if st := s.llmProfiles(); st != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		pool, perr := poolFromProfiles(ctx, st)
		cancel()
		if perr == nil && len(pool.Profiles()) > 0 {
			// The active profile is ALWAYS first in the chain (llmpool's
			// ordering guarantee) - it is what the next call rides.
			active := pool.Profiles()[0]
			writeJSON(w, http.StatusOK, aiResolveResponse{
				Source: "profiles", Model: active.Model,
				Provider: string(active.Format), Profiles: len(pool.Profiles()),
			})
			return
		}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cfg.Enabled && cfg.Model != "" {
		writeJSON(w, http.StatusOK, aiResolveResponse{
			Source: "local-config", Model: cfg.Model, Provider: cfg.Provider,
		})
		return
	}
	writeJSON(w, http.StatusOK, aiResolveResponse{Source: "none"})
}

// llmTestResponse is the result of POST /api/llm/test. Failures are reported
// in the body (ok=false) rather than as HTTP errors so the UI can show the
// reason next to the Test button.
type llmTestResponse struct {
	OK        bool     `json:"ok"`
	Endpoint  string   `json:"endpoint"`
	Provider  string   `json:"provider"`
	Model     string   `json:"model"`
	LatencyMS int64    `json:"latency_ms"`
	Models    []string `json:"models,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// getLLMConfig handles GET /api/llm.
func (s *Server) getLLMConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	path, _ := llm.ConfigPath()
	writeJSON(w, http.StatusOK, llmConfigResponse{Config: cfg, Path: path})
}

// putLLMConfig handles PUT /api/llm. The body is the full config; it is
// validated before anything is written.
func (s *Server) putLLMConfig(w http.ResponseWriter, r *http.Request) {
	var cfg llm.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := llm.Save(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	path, _ := llm.ConfigPath()
	writeJSON(w, http.StatusOK, llmConfigResponse{Config: cfg, Path: path})
}

// postLLMTest handles POST /api/llm/test. Optional body overrides let the
// Settings screen test unsaved values.
func (s *Server) postLLMTest(w http.ResponseWriter, r *http.Request) {
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var body struct {
		BaseURL    string `json:"base_url"`
		Provider   string `json:"provider"`
		Model      string `json:"model"`
		TimeoutSec int    `json:"timeout_seconds"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	if body.BaseURL != "" {
		cfg.BaseURL = body.BaseURL
	}
	if body.Provider != "" {
		cfg.Provider = body.Provider
	}
	if body.Model != "" {
		cfg.Model = body.Model
	}
	if body.TimeoutSec != 0 {
		cfg.TimeoutSec = body.TimeoutSec
	}
	cfg.Normalize()
	if err := cfg.ValidateForUse(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	resp := llmTestResponse{Endpoint: cfg.BaseURL, Provider: cfg.Provider, Model: cfg.Model}
	client, err := llm.New(cfg)
	if err != nil {
		resp.Error = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout())
	defer cancel()

	start := time.Now()
	if err := client.Health(ctx); err != nil {
		resp.Error = err.Error()
		resp.LatencyMS = time.Since(start).Milliseconds()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	tags, err := client.Tags(ctx)
	if err != nil {
		resp.Error = err.Error()
		resp.LatencyMS = time.Since(start).Milliseconds()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Models = tags

	var probe struct {
		OK bool `json:"ok"`
	}
	if _, err := client.ChatJSON(ctx,
		"You are a connectivity probe. Reply with one JSON object and nothing else.",
		`Return exactly {"ok":true}`, &probe); err != nil {
		resp.Error = err.Error()
		resp.LatencyMS = time.Since(start).Milliseconds()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.LatencyMS = time.Since(start).Milliseconds()
	resp.OK = probe.OK
	if !probe.OK {
		resp.Error = "probe replied but ok was false"
	}
	writeJSON(w, http.StatusOK, resp)
}

// getLLMModels handles GET /api/llm/models.
func (s *Server) getLLMModels(w http.ResponseWriter, r *http.Request) {
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	client, err := llm.New(cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout())
	defer cancel()
	tags, err := client.Tags(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": tags})
}
