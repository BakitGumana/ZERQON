package web

// The advisory resolver: the LLM profile chain serves the v1 advisory passes
// when the registry has usable profiles, even with llm.json disabled - the
// operator's star is an explicit model choice and should not require
// configuring the same provider twice.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestAdvisoryClientPrefersProfileChain(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json")) // Local AI stays off/disabled

	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer prov.Close()

	st := storage.NewMemoryLLMProfiles()
	if err := st.Create(context.Background(), &storage.LLMProfile{
		Name: "chain", Format: "openai", BaseURL: prov.URL, Model: "served-model", Priority: 1,
	}, "sk-test"); err != nil {
		t.Fatal(err)
	}
	srv := New(nil, "")
	srv.V2 = &V2Deps{LLM: st}

	client, chain, err := srv.advisoryClient(llm.Config{}) // disabled Local AI
	if err != nil {
		t.Fatal(err)
	}
	if !chain || client == nil {
		t.Fatalf("chain = %v client = %v, want the profile chain", chain, client)
	}
	if client.Model() != "served-model" {
		t.Fatalf("Model() = %q, want the active profile's model", client.Model())
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := client.ChatJSON(context.Background(), "s", "u", &out); err != nil {
		t.Fatalf("ChatJSON over the chain: %v", err)
	}
	if !out.OK {
		t.Fatalf("out = %+v", out)
	}
}

// Nothing configured: nil client, no error (the caller decides the 409).
func TestAdvisoryClientNothingConfigured(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	srv := New(nil, "")
	srv.V2 = &V2Deps{} // no profile registry, Local AI config disabled
	client, chain, err := srv.advisoryClient(llm.Config{})
	if err != nil || client != nil || chain {
		t.Fatalf("client = %v chain = %v err = %v, want nil/false/nil", client, chain, err)
	}
	// An unusable registry (no profiles) falls through to the disabled config.
	srv.V2 = &V2Deps{LLM: storage.NewMemoryLLMProfiles()}
	client, chain, err = srv.advisoryClient(llm.Config{})
	if err != nil || client != nil || chain {
		t.Fatalf("fallback: client = %v chain = %v err = %v, want nil/false/nil", client, chain, err)
	}
}

// The scripted reply above is the strict JSON the planner contract expects.
func TestAdvisoryClientJSONShape(t *testing.T) {
	var payload map[string]any
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"}}]}`))
	}))
	defer prov.Close()
	st := storage.NewMemoryLLMProfiles()
	if err := st.Create(context.Background(), &storage.LLMProfile{
		Name: "chain", Format: "openai", BaseURL: prov.URL, Model: "m", Priority: 1,
	}, "sk"); err != nil {
		t.Fatal(err)
	}
	srv := New(nil, "")
	srv.V2 = &V2Deps{LLM: st}
	client, chain, err := srv.advisoryClient(llm.Config{})
	if err != nil || !chain {
		t.Fatalf("chain = %v err = %v", chain, err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := client.ChatJSON(context.Background(), "s", "u", &out); err != nil {
		t.Fatal(err)
	}
	if payload["stream"] != false {
		t.Fatalf("planner request stream = %v, want false", payload["stream"])
	}
}
