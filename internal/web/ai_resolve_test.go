package web

// The AI resolve endpoint: screens show WHICH model the next run rides.
// The LLM profile registry wins over the legacy Local AI config - the exact
// resolution advisoryClient applies - and nothing is invented when neither
// is configured.

import (
	"context"
	"net/http"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Note: the profiles test is hermetic because New(nil, "") wires the memory
// profile store; the none-test isolates llm.json via ZERQON_LLM_CONFIG.

func TestAIResolveProfiles(t *testing.T) {
	srv, st := newLLMServer(t)
	if err := st.Create(context.Background(), &storage.LLMProfile{
		Name: "main", Format: "anthropic", BaseURL: "https://api.anthropic.com",
		Model: "claude-opus-4-8",
	}, "sealed-key-0001"); err != nil {
		t.Fatalf("create profile: %v", err)
	}
	res, out := v2Request(t, srv, http.MethodGet, "/api/ai/resolve", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("resolve = %d (%v)", res.StatusCode, out)
	}
	if out["source"] != "profiles" {
		t.Fatalf("source = %v, want profiles", out["source"])
	}
	if out["model"] != "claude-opus-4-8" || out["provider"] != "anthropic" {
		t.Fatalf("resolved model = %v", out)
	}
	// One profile = a 1-profile chain (the number is the honest chain length).
	if n, _ := out["profiles"].(float64); n != 1 {
		t.Fatalf("profiles = %v", out["profiles"])
	}
}

func TestAIResolveNone(t *testing.T) {
	// Isolate from the operator's real llm.json (this machine HAS one): the
	// config path env points at a file that does not exist, which reads as
	// the disabled defaults.
	t.Setenv("ZERQON_LLM_CONFIG", t.TempDir()+"/absent-llm.json")
	srv := New(nil, "")
	res, out := v2Request(t, srv, http.MethodGet, "/api/ai/resolve", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("resolve = %d (%v)", res.StatusCode, out)
	}
	if out["source"] != "none" {
		t.Fatalf("unconfigured install must read none: %v", out)
	}
	if _, has := out["model"]; has {
		t.Fatalf("nothing configured - a model must not be invented: %v", out)
	}
}
