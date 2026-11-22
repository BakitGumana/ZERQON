package llm

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigIsOff(t *testing.T) {
	c := DefaultConfig()
	if c.Enabled {
		t.Fatal("default config must be disabled")
	}
	if !c.Redact {
		t.Fatal("redaction must default to on")
	}
	if c.Provider != ProviderOllama || c.Model != DefaultModel {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if !c.Features.Triage || c.Features.Scraper || c.Features.Report || c.Features.Plan {
		t.Fatalf("only triage should default on: %+v", c.Features)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	c, err := LoadFile(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("missing file must not error: %v", err)
	}
	if c.Enabled {
		t.Fatal("missing file must stay disabled")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "llm.json")
	want := DefaultConfig()
	want.Enabled = true
	want.Model = "qwen3.5:9b"
	want.Features.Report = true
	if err := SaveFile(path, want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !got.Enabled || got.Model != want.Model || !got.Features.Report {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

func TestValidateRejectsRemoteByDefault(t *testing.T) {
	c := DefaultConfig()
	c.BaseURL = "http://192.168.1.10:11434"
	if err := c.Validate(); err == nil {
		t.Fatal("remote endpoint must be rejected without allow_remote")
	}
	c.AllowRemote = true
	if err := c.Validate(); err != nil {
		t.Fatalf("remote endpoint should be allowed when explicit: %v", err)
	}
}

func TestValidateAcceptsLoopbackVariants(t *testing.T) {
	for _, base := range []string{
		"http://127.0.0.1:11434",
		"http://localhost:11434",
		"http://[::1]:11434",
	} {
		c := DefaultConfig()
		c.BaseURL = base
		if err := c.Validate(); err != nil {
			t.Fatalf("%s should validate: %v", base, err)
		}
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.Provider = "magic" },
		func(c *Config) { c.BaseURL = "not a url" },
		func(c *Config) { c.BaseURL = "ftp://127.0.0.1:1" },
		func(c *Config) { c.Model = "  " },
		func(c *Config) { c.TimeoutSec = 1 },
		func(c *Config) { c.TimeoutSec = 999 },
		func(c *Config) { c.MaxTokens = 1 },
		func(c *Config) { c.MaxTokens = 99999 },
		func(c *Config) { c.BudgetTokens = -1 },
	}
	for i, mutate := range cases {
		c := DefaultConfig()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d should fail validation: %+v", i, c)
		}
	}
}

func TestNormalizeFillsBlanksWithoutEnabling(t *testing.T) {
	c := Config{Enabled: false}
	c.Normalize()
	if c.Provider != DefaultProvider || c.BaseURL != DefaultBaseURL || c.Model != DefaultModel {
		t.Fatalf("normalize did not fill defaults: %+v", c)
	}
	if c.Enabled {
		t.Fatal("normalize must never enable")
	}
	if c.Timeout() <= 0 {
		t.Fatal("timeout must be positive")
	}
}

func TestApplyEnvOverlay(t *testing.T) {
	t.Setenv("ZERQON_LLM_ENABLED", "true")
	t.Setenv("ZERQON_LLM_URL", "http://127.0.0.1:9999/")
	t.Setenv("ZERQON_LLM_MODEL", "granite4.2:3b")
	t.Setenv("ZERQON_LLM_PROVIDER", "openai")
	c := DefaultConfig()
	c.ApplyEnv()
	if !c.Enabled || c.BaseURL != "http://127.0.0.1:9999" || c.Model != "granite4.2:3b" || c.Provider != ProviderOpenAI {
		t.Fatalf("env overlay not applied: %+v", c)
	}
}

func TestEnabledFor(t *testing.T) {
	c := DefaultConfig()
	c.Features.Triage = true
	if c.EnabledFor("triage") {
		t.Fatal("feature must not be enabled while the master switch is off")
	}
	c.Enabled = true
	if !c.EnabledFor("triage") {
		t.Fatal("triage should be enabled")
	}
	if c.EnabledFor("plan") || c.EnabledFor("nonsense") {
		t.Fatal("unexpected feature enabled")
	}
	if !strings.Contains(DefaultModel, "4b") {
		t.Fatalf("default model should be the 4B tag, got %q", DefaultModel)
	}
}
