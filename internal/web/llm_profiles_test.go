package web

// G2.1 route tests over the memory LLM profile store: CRUD with validation,
// the masked-key contract (an API key never comes back), the active star and
// the health route with a stubbed store.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/storage"
)

func newLLMServer(t *testing.T) (*Server, storage.LLMProfileStore) {
	t.Helper()
	srv := New(nil, "")
	st := storage.NewMemoryLLMProfiles()
	srv.V2 = &V2Deps{LLM: st}
	return srv, st
}

func TestV2LLMProfileLifecycle(t *testing.T) {
	srv, st := newLLMServer(t)

	// create a hosted profile with a key
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "main", "format": "anthropic", "base_url": "https://api.anthropic.com", "model": "claude-opus-4-8", "api_key": "sealed-key-0001", "priority": 1})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("no id: %v", out)
	}
	// masked hint only - the key never comes back
	if hint, _ := out["key_hint"].(string); !strings.HasSuffix(hint, "0001") || strings.Contains(hint, "sealed-key-0001") {
		t.Fatalf("key hint leaks: %q", hint)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "sealed-key-0001") {
		t.Fatalf("api key leaked in response: %s", raw)
	}

	// key round-trips engine-side (unseal path)
	if k, err := st.APIKey(context.Background(), id); err != nil || k != "sealed-key-0001" {
		t.Fatalf("APIKey: %q %v", k, err)
	}

	// validation: hosted provider without a key refused; unknown format refused
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "x", "format": "openai", "base_url": "https://api.openai.com", "model": "gpt-x"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("keyless hosted profile accepted (%d)", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "x", "format": "bedrock", "model": "m"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown format accepted (%d)", res.StatusCode)
	}

	// keyless ollama is allowed
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "local", "format": "ollama", "base_url": "http://127.0.0.1:11434", "model": "llama3"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("ollama create = %d", res.StatusCode)
	}

	// activate the second profile; exactly one active
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/"+out2ID(t, srv, "local")+"/activate",
		map[string]bool{})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("activate = %d", res.StatusCode)
	}
	var profiles []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &profiles); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	active := 0
	for _, p := range profiles {
		if p.Active {
			active++
			if p.Name != "local" {
				t.Errorf("wrong profile active: %s", p.Name)
			}
		}
	}
	if active != 1 {
		t.Fatalf("active count = %d, want 1", active)
	}

	// update: rotate the key → hint updates, old key replaced
	res, _ = v2Request(t, srv, http.MethodPatch, "/api/v2/llm/profiles/"+id,
		map[string]any{"api_key": "sealed-key-0002", "priority": 2, "max_tokens": 32768})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("update = %d", res.StatusCode)
	}
	if k, err := st.APIKey(context.Background(), id); err != nil || k != "sealed-key-0002" {
		t.Fatalf("rotated key: %q %v", k, err)
	}

	// the reasoning cap survived the metadata round-trip
	var updated []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &updated); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	for _, p := range updated {
		if p.ID == id && p.MaxTokens != 32768 {
			t.Fatalf("max_tokens = %d, want 32768", p.MaxTokens)
		}
	}

	// update with no api_key (the edit form leaves it blank because the key
	// is never returned): the saved key and its hint must survive.
	res, _ = v2Request(t, srv, http.MethodPatch, "/api/v2/llm/profiles/"+id,
		map[string]any{"max_tokens": 16384})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("update without api_key = %d", res.StatusCode)
	}
	if k, err := st.APIKey(context.Background(), id); err != nil || k != "sealed-key-0002" {
		t.Fatalf("blank-key update lost the saved key: %q %v", k, err)
	}
	var kept []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &kept); code != http.StatusOK {
		t.Fatalf("list after blank-key update = %d", code)
	}
	for _, p := range kept {
		if p.ID == id {
			if p.MaxTokens != 16384 {
				t.Fatalf("max_tokens after blank-key update = %d, want 16384", p.MaxTokens)
			}
			if !strings.HasSuffix(p.KeyHint, "0002") {
				t.Fatalf("blank-key update rewrote key hint: %q", p.KeyHint)
			}
		}
	}

	// delete
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/llm/profiles/"+id, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	if _, err := st.APIKey(context.Background(), id); err == nil {
		t.Error("sealed key survived profile delete")
	}
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/llm/profiles/"+id, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("delete again = %d, want 404", res.StatusCode)
	}
}

func TestV2LLMHealthRoute(t *testing.T) {
	srv, st := newLLMServer(t)
	// no profiles → empty health list, not an error
	var health []map[string]any
	if code := v2List(t, srv, "/api/v2/llm/health", &health); code != http.StatusOK {
		t.Fatalf("health = %d", code)
	}
	if len(health) != 0 {
		t.Fatalf("health = %v", health)
	}
	// with a profile the route probes the real endpoint - an unreachable
	// base_url yields ok=false entries, still HTTP 200
	_ = st.Create(context.Background(), &storage.LLMProfile{Name: "dead", Format: "openai", BaseURL: "http://127.0.0.1:1", Model: "x"}, "sk-test")
	if code := v2List(t, srv, "/api/v2/llm/health", &health); code != http.StatusOK {
		t.Fatalf("health with profile = %d", code)
	}
	if len(health) != 1 || health[0]["ok"] != false {
		t.Fatalf("health = %v", health)
	}
}

func out2ID(t *testing.T, srv *Server, name string) string {
	t.Helper()
	var profiles []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &profiles); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	for _, p := range profiles {
		if p.Name == name {
			return p.ID
		}
	}
	t.Fatalf("profile %q not found", name)
	return ""
}

// scriptedLLMProvider serves the endpoints the probe and model listing hit:
// GET /v1/models lists ids, POST /v1/chat/completions answers (with or
// without native tools).
func scriptedLLMProvider(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models"):
			_, _ = w.Write([]byte(`{"data":[{"id":"test-model"},{"id":"test-model-mini"}]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
		}
	}))
}

func TestV2LLMProfileTestDraftAndModels(t *testing.T) {
	srv, st := newLLMServer(t)
	prov := scriptedLLMProvider(t)
	defer prov.Close()

	// draft test: fields not saved, the key is used in memory only
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/test",
		map[string]any{"format": "openai", "base_url": prov.URL, "model": "test-model", "api_key": "sk-draft"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("draft test = %d (%v)", res.StatusCode, out)
	}
	if out["ok"] != true {
		t.Fatalf("draft probe not ok: %v", out)
	}
	if models, ok := out["models"].([]any); !ok || len(models) != 2 {
		t.Fatalf("draft models = %v", out["models"])
	}
	if out["native_tools"] != true {
		t.Fatalf("native_tools = %v, want true (stub accepts tools)", out["native_tools"])
	}
	var profiles []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &profiles); code != http.StatusOK || len(profiles) != 0 {
		t.Fatalf("draft test stored something: %d profiles (%d)", len(profiles), code)
	}

	// validation
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/test",
		map[string]any{"format": "openai", "base_url": prov.URL})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("draft without model accepted (%d)", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/test",
		map[string]any{"format": "bedrock", "model": "m"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("draft with unknown format accepted (%d)", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/test",
		map[string]any{"format": "openai", "model": "m"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("hosted draft without base_url accepted (%d)", res.StatusCode)
	}

	// stored profile: per-profile models and probe
	res, out = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "stub", "format": "openai", "base_url": prov.URL, "model": "test-model", "api_key": "sk-stored"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)

	var modelsOut struct {
		Models []string `json:"models"`
	}
	if code := v2List(t, srv, "/api/v2/llm/profiles/"+id+"/models", &modelsOut); code != http.StatusOK {
		t.Fatalf("models = %d", code)
	}
	if len(modelsOut.Models) != 2 || modelsOut.Models[0] != "test-model" {
		t.Fatalf("models = %v", modelsOut.Models)
	}

	res, out = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/"+id+"/probe", map[string]bool{})
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("probe = %d (%v)", res.StatusCode, out)
	}

	// unknown profile ids 404
	if code := v2List(t, srv, "/api/v2/llm/profiles/nope/models", &modelsOut); code != http.StatusNotFound {
		t.Errorf("models for unknown profile = %d, want 404", code)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/nope/probe", map[string]bool{})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("probe for unknown profile = %d, want 404", res.StatusCode)
	}
	_ = st
}

// Editing an existing profile leaves the key field blank (saved keys are
// never sent back). "Test this profile" must reuse the stored key instead of
// failing auth and making the operator re-enter the key.
func TestV2LLMProfileDraftTestReusesSavedKey(t *testing.T) {
	srv, _ := newLLMServer(t)
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-stored" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = w.Write([]byte(`{"data":[{"id":"test-model"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer prov.Close()

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "stub", "format": "openai", "base_url": prov.URL, "model": "test-model", "api_key": "sk-stored"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)

	// No api_key in the draft body, but id identifies the saved profile.
	res, out = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles/test",
		map[string]any{"id": id, "format": "openai", "base_url": prov.URL, "model": "test-model"})
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("draft test with saved key = %d (%v)", res.StatusCode, out)
	}
}

// The first profile a fresh install adds becomes the active star: adding one
// provider should make it run without hunting for the star toggle.
func TestV2LLMFirstProfileAutoActivates(t *testing.T) {
	srv, _ := newLLMServer(t)
	res, _ := v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "nim", "format": "openai", "base_url": "https://integrate.api.nvidia.com/v1", "model": "z-ai/glm-5.3-flash", "api_key": "nvapi-test"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", res.StatusCode)
	}
	var profiles []storage.LLMProfile
	if code := v2List(t, srv, "/api/v2/llm/profiles", &profiles); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if len(profiles) != 1 || !profiles[0].Active {
		t.Fatalf("first profile not active: %+v", profiles)
	}
	// a second profile does not steal the star
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/llm/profiles",
		map[string]any{"name": "two", "format": "openai", "base_url": "https://api.openai.com/v1", "model": "gpt", "api_key": "sk", "priority": 2})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("second create = %d", res.StatusCode)
	}
	if code := v2List(t, srv, "/api/v2/llm/profiles", &profiles); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	active := 0
	for _, p := range profiles {
		if p.Active {
			active++
			if p.Name != "nim" {
				t.Errorf("wrong star: %s", p.Name)
			}
		}
	}
	if active != 1 {
		t.Fatalf("active count = %d, want 1", active)
	}
}
