package llm

import (
	"path/filepath"
	"testing"
)

func validConfig() Config {
	c := DefaultConfig()
	c.BaseURL = "http://127.0.0.1:11434"
	c.Model = "test-model"
	return c
}

func TestDefaultConfigIsOffAndUnconfigured(t *testing.T) {
	c := DefaultConfig()
	if c.Enabled {
		t.Fatal("default config must be disabled")
	}
	if !c.Redact {
		t.Fatal("redaction must default to on")
	}
	if c.Provider != ProviderOllama {
		t.Fatalf("unexpected default provider: %+v", c)
	}
	if c.BaseURL != "" || c.Model != "" || c.DeepModel != "" || c.EmbedModel != "" {
		t.Fatalf("defaults must not preconfigure an endpoint or model: %+v", c)
	}
	if !c.Features.Triage || c.Features.Scraper || c.Features.Report || c.Features.Plan {
		t.Fatalf("only triage should default on: %+v", c.Features)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("blank disabled defaults must validate: %v", err)
	}
}

func TestEnableRequiresOwnEndpointAndModel(t *testing.T) {
	c := DefaultConfig()
	c.Enabled = true
	if err := c.Validate(); err == nil {
		t.Fatal("enabling without an endpoint must fail")
	}
	c.BaseURL = "http://127.0.0.1:11434"
	if err := c.Validate(); err == nil {
		t.Fatal("enabling without a model must fail")
	}
	c.Model = "my-model"
	if err := c.Validate(); err != nil {
		t.Fatalf("complete config should validate: %v", err)
	}
	c.Features.Embeddings = true
	if err := c.Validate(); err == nil {
		t.Fatal("enabling embeddings without an embedding model must fail")
	}
	c.EmbedModel = "my-embed-model"
	if err := c.Validate(); err != nil {
		t.Fatalf("embeddings config with its own model should validate: %v", err)
	}
}

func TestValidateForUseRequiresEndpointAndModelEvenWhenDisabled(t *testing.T) {
	c := DefaultConfig()
	if err := c.ValidateForUse(); err == nil {
		t.Fatal("a blank config must not be usable as a client")
	}
	c.BaseURL = "http://127.0.0.1:11434"
	if err := c.ValidateForUse(); err == nil {
		t.Fatal("a config without a model must not be usable as a client")
	}
	c.Model = "my-model"
	if err := c.ValidateForUse(); err != nil {
		t.Fatalf("complete disabled config should be testable: %v", err)
	}
}

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	c, err := LoadFile(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("missing file must not error: %v", err)
	}
	if c.Enabled || c.BaseURL != "" || c.Model != "" {
		t.Fatalf("missing file must leave the install unconfigured: %+v", c)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "llm.json")
	want := validConfig()
	want.Enabled = true
	want.Model = "my-model"
	want.DeepModel = "my-deep-model"
	want.EmbedModel = "my-embed-model"
	want.Features.Report = true
	if err := SaveFile(path, want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !got.Enabled || got.Model != want.Model || got.DeepModel != want.DeepModel ||
		got.EmbedModel != want.EmbedModel || !got.Features.Report {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

func TestValidateRejectsRemoteByDefault(t *testing.T) {
	c := validConfig()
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
		c := validConfig()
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
		c := validConfig()
		c.Enabled = true
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d should fail validation: %+v", i, c)
		}
	}
}

func TestNormalizeKeepsBlankModelFieldsAndDoesNotEnable(t *testing.T) {
	c := Config{Enabled: false}
	c.Normalize()
	if c.Provider != DefaultProvider || c.BaseURL != "" || c.Model != "" || c.DeepModel != "" || c.EmbedModel != "" {
		t.Fatalf("normalize must not invent an endpoint or models: %+v", c)
	}
	if c.Enabled {
		t.Fatal("normalize must never enable")
	}
	if c.Timeout() <= 0 {
		t.Fatal("timeout must be positive")
	}
	if c.TimeoutSec != DefaultTimeoutSec || c.MaxTokens != DefaultMaxTokens || c.BudgetTokens != DefaultBudget {
		t.Fatalf("optional limits should still default: %+v", c)
	}
}

func TestApplyEnvOverlay(t *testing.T) {
	t.Setenv("ZERQON_LLM_ENABLED", "true")
	t.Setenv("ZERQON_LLM_URL", "http://127.0.0.1:9999/")
	t.Setenv("ZERQON_LLM_MODEL", "my-model")
	t.Setenv("ZERQON_LLM_PROVIDER", "openai")
	c := DefaultConfig()
	c.ApplyEnv()
	if !c.Enabled || c.BaseURL != "http://127.0.0.1:9999" || c.Model != "my-model" || c.Provider != ProviderOpenAI {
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
}
