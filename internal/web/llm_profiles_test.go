package web

// G2.1 route tests over the memory LLM profile store: CRUD with validation,
// the masked-key contract (an API key never comes back), the active star and
// the health route with a stubbed store.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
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
		map[string]any{"name": "main", "format": "anthropic", "base_url": "https://api.anthropic.com", "model": "claude-opus-4-8", "api_key": "sk-ant-secret-1234", "priority": 1})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("no id: %v", out)
	}
	// masked hint only — the key never comes back
	if hint, _ := out["key_hint"].(string); !strings.HasSuffix(hint, "1234") || strings.Contains(hint, "secret") {
		t.Fatalf("key hint leaks: %q", hint)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "sk-ant-secret") {
		t.Fatalf("api key leaked in response: %s", raw)
	}

	// key round-trips engine-side (unseal path)
	if k, err := st.APIKey(context.Background(), id); err != nil || k != "sk-ant-secret-1234" {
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
		map[string]any{"api_key": "sk-ant-rotated-9999", "priority": 2})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("update = %d", res.StatusCode)
	}
	if k, err := st.APIKey(context.Background(), id); err != nil || k != "sk-ant-rotated-9999" {
		t.Fatalf("rotated key: %q %v", k, err)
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
	// with a profile the route probes the real endpoint — an unreachable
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
