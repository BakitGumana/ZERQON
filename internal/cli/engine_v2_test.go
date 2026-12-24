package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckEngineAcceptsV2(t *testing.T) {
	for _, engine := range []string{"", "v1", "v2", "V2"} {
		if err := checkEngine(engine); err != nil {
			t.Fatalf("engine %q must be accepted: %v", engine, err)
		}
	}
	if err := checkEngine("v3"); err == nil {
		t.Fatal("unknown engine must be refused")
	}
}

func TestEngineV2RequiresModel(t *testing.T) {
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	// No config file: local AI is disabled - v2 must say so clearly rather
	// than silently falling back to v1.
	err := executeScan("https://t.example", &scanOptions{engine: "v2", mode: "safe"})
	if err == nil || !strings.Contains(err.Error(), "engine v2 needs a model") {
		t.Fatalf("v2 without a model must fail with the honest message: %v", err)
	}
}
