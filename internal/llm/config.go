// Package llm is the local-model transport for ZERQON's advisory analyst.
//
// It is deliberately narrow: it speaks to an Ollama (or OpenAI-compatible)
// endpoint, asks for one JSON object, and returns it. It never scans, never
// sends target requests, and is off by default. The deterministic detection
// engine remains the only source of verdicts, severities and confidence.
package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Providers understood by New.
const (
	ProviderOllama = "ollama"
	ProviderOpenAI = "openai"
)

// Defaults for optional limits. Endpoint and model are intentionally blank:
// the operator supplies their own local or hosted model before enabling AI.
const (
	DefaultProvider   = ProviderOllama
	DefaultTimeoutSec = 60
	DefaultMaxTokens  = 512
	DefaultBudget     = 200000
)

// ErrDisabled is returned by callers that require an enabled config.
var ErrDisabled = errors.New("llm: disabled")

// Features selects which advisory passes may run. Every pass is optional and
// off unless explicitly enabled.
type Features struct {
	Triage     bool `json:"triage"`     // post-scan finding review
	Scraper    bool `json:"scraper"`    // page/bundle/API annotations
	Report     bool `json:"report"`     // report narrative (phase 3)
	Plan       bool `json:"plan"`       // post-scan next-step suggestions (phase 4)
	Embeddings bool `json:"embeddings"` // semantic index of scraped pages
	Payloads   bool `json:"payloads"`   // draft one payload per finding (phase 5, off by default, advisory only)
	Agent      bool `json:"agent"`      // autonomous GET-only exploration loop (phase 6a, off by default, capped)
}

// EnabledFor reports whether the named pass is on. Unknown names are off.
func (f Features) EnabledFor(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "triage":
		return f.Triage
	case "scraper":
		return f.Scraper
	case "report":
		return f.Report
	case "plan":
		return f.Plan
	case "embeddings":
		return f.Embeddings
	case "payloads":
		return f.Payloads
	case "agent":
		return f.Agent
	default:
		return false
	}
}

// Config is the persisted local-AI configuration. It contains no secrets:
// a future remote provider reads its key from ZERQON_LLM_API_KEY only.
type Config struct {
	Enabled      bool     `json:"enabled"`
	Provider     string   `json:"provider"`
	BaseURL      string   `json:"base_url"`
	Model        string   `json:"model"`
	DeepModel    string   `json:"deep_review_model,omitempty"`
	EmbedModel   string   `json:"embed_model,omitempty"`
	TimeoutSec   int      `json:"timeout_seconds"`
	MaxTokens    int      `json:"max_tokens"`
	BudgetTokens int      `json:"budget_tokens_per_scan"`
	AllowRemote  bool     `json:"allow_remote"`
	Redact       bool     `json:"redact"`
	Features     Features `json:"features"`
}

// DefaultConfig returns the conservative, off-by-default configuration. It
// deliberately carries no endpoint, model, deep model or embedding model so a
// fresh install cannot call an LLM until the operator configures their own.
func DefaultConfig() Config {
	return Config{
		Enabled:      false,
		Provider:     DefaultProvider,
		TimeoutSec:   DefaultTimeoutSec,
		MaxTokens:    DefaultMaxTokens,
		BudgetTokens: DefaultBudget,
		AllowRemote:  false,
		Redact:       true,
		Features:     Features{Triage: true},
	}
}

// ConfigPath returns the config file path: ZERQON_LLM_CONFIG when set
// (portable installs, tests), otherwise <config>/zerqon/llm.json
// (e.g. %APPDATA%\zerqon\llm.json).
func ConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("ZERQON_LLM_CONFIG")); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("llm: config dir: %w", err)
	}
	return filepath.Join(dir, "zerqon", "llm.json"), nil
}

// Load reads the user config. A missing file is not an error: the defaults
// are returned so an unconfigured install stays disabled and silent.
func Load() (Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return DefaultConfig(), err
	}
	return LoadFile(path)
}

// LoadFile reads a specific config file (used by tests).
func LoadFile(path string) (Config, error) {
	c := DefaultConfig()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("llm: read config: %w", err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return DefaultConfig(), fmt.Errorf("llm: parse %s: %w", path, err)
	}
	c.Normalize()
	return c, nil
}

// Save writes the config to the user path with 0600 permissions.
func Save(c Config) error {
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	return SaveFile(path, c)
}

// SaveFile writes the config to a specific path (used by tests).
func SaveFile(path string, c Config) error {
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("llm: mkdir: %w", err)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("llm: encode config: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("llm: write config: %w", err)
	}
	return nil
}

// Normalize trims whitespace and fills optional limits. It never enables
// anything (Enabled stays exactly as loaded) and never invents an endpoint or
// model: those must come from the operator's config or the environment.
func (c *Config) Normalize() {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider == "" {
		c.Provider = DefaultProvider
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	c.Model = strings.TrimSpace(c.Model)
	c.DeepModel = strings.TrimSpace(c.DeepModel)
	c.EmbedModel = strings.TrimSpace(c.EmbedModel)
	if c.TimeoutSec == 0 {
		c.TimeoutSec = DefaultTimeoutSec
	}
	if c.MaxTokens == 0 {
		c.MaxTokens = DefaultMaxTokens
	}
	if c.BudgetTokens == 0 {
		c.BudgetTokens = DefaultBudget
	}
}

// Timeout returns the per-request timeout as a duration.
func (c Config) Timeout() time.Duration {
	if c.TimeoutSec <= 0 {
		return DefaultTimeoutSec * time.Second
	}
	return time.Duration(c.TimeoutSec) * time.Second
}

// EnabledFor reports whether the config and the named pass are both on.
func (c Config) EnabledFor(feature string) bool {
	return c.Enabled && c.Features.EnabledFor(feature)
}

// Validate rejects unsafe or nonsensical settings. A non-loopback endpoint
// requires AllowRemote to be explicitly true. A disabled config may be blank
// (fresh install); enabling it requires the operator's own endpoint and model.
func (c Config) Validate() error {
	switch c.Provider {
	case ProviderOllama, ProviderOpenAI:
	default:
		return fmt.Errorf("llm: unknown provider %q (want ollama or openai)", c.Provider)
	}
	base := strings.TrimSpace(c.BaseURL)
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("llm: base_url %q is not a valid URL", c.BaseURL)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("llm: base_url scheme must be http or https")
		}
		if !c.AllowRemote && !isLoopback(u.Hostname()) {
			return fmt.Errorf("llm: base_url %q is not loopback (set allow_remote to use a remote endpoint)", c.BaseURL)
		}
	}
	model := strings.TrimSpace(c.Model)
	if c.Enabled {
		if base == "" {
			return fmt.Errorf("llm: base_url is required")
		}
		if model == "" {
			return fmt.Errorf("llm: model is required")
		}
		if c.Features.Embeddings && strings.TrimSpace(c.EmbedModel) == "" {
			return fmt.Errorf("llm: embed_model is required when semantic page index is enabled")
		}
	}
	if c.TimeoutSec < 5 || c.TimeoutSec > 300 {
		return fmt.Errorf("llm: timeout_seconds must be 5..300")
	}
	if c.MaxTokens < 128 || c.MaxTokens > 2048 {
		return fmt.Errorf("llm: max_tokens must be 128..2048")
	}
	if c.BudgetTokens < 0 {
		return fmt.Errorf("llm: budget_tokens_per_scan must be >= 0")
	}
	return nil
}

// ValidateForUse requires a complete endpoint and model before building a
// client, even when the persisted config is disabled (Test connection and
// explicit CLI probes run against a disabled config).
func (c Config) ValidateForUse() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		return fmt.Errorf("llm: base_url is required")
	}
	if strings.TrimSpace(c.Model) == "" {
		return fmt.Errorf("llm: model is required")
	}
	return nil
}

// isLoopback reports whether host is a loopback name or address.
func isLoopback(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ApplyEnv overlays ZERQON_LLM_* environment variables on c. Explicit CLI
// flags are applied after this by the caller and therefore win.
func (c *Config) ApplyEnv() {
	if v, ok := os.LookupEnv("ZERQON_LLM_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Enabled = b
		}
	}
	if v := strings.TrimSpace(os.Getenv("ZERQON_LLM_URL")); v != "" {
		c.BaseURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("ZERQON_LLM_MODEL")); v != "" {
		c.Model = v
	}
	if v := strings.TrimSpace(os.Getenv("ZERQON_LLM_PROVIDER")); v != "" {
		c.Provider = strings.ToLower(v)
	}
	if v, ok := os.LookupEnv("ZERQON_LLM_ALLOW_REMOTE"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			c.AllowRemote = b
		}
	}
	c.Normalize()
}

// Resolve loads the file config and applies the environment overlay. It is
// the config the CLI and web server should use for actual calls.
func Resolve() (Config, error) {
	c, err := Load()
	c.ApplyEnv()
	return c, err
}
