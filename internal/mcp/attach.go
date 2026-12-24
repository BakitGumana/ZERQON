package mcp

// Config + registry attachment (roadmap phase 6): a JSON list of servers -
// stdio commands or http endpoints, each with an optional allowlist of
// tools. Attachment namespaced every remote tool as <server>_<tool> so the
// catalog stays readable and collisions impossible, and grades each
// adapter with the operator's declared risk (default network: a remote
// server's tools are opaque, so they never pass for "read" by default).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// ServerConfig is one MCP server entry.
type ServerConfig struct {
	Name         string            `json:"name"`
	Transport    string            `json:"transport"` // "stdio" | "http"
	Command      string            `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	URL          string            `json:"url,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	AllowedTools []string          `json:"allowed_tools,omitempty"`
	// Risk overrides the default network grade ("read"|"network"|"write").
	Risk string `json:"risk,omitempty"`
}

// ConfigPath resolves the MCP config: ZERQON_MCP_CONFIG, else
// ~/.zerqon/mcp-servers.json. Missing file = no servers (not an error).
func ConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("ZERQON_MCP_CONFIG")); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".zerqon", "mcp-servers.json")
}

// LoadConfig reads the server list. A missing file is an empty list.
func LoadConfig() ([]ServerConfig, error) {
	p := ConfigPath()
	if p == "" {
		return nil, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("mcp: read config: %w", err)
	}
	var cfg []ServerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("mcp: decode config %s: %w", p, err)
	}
	return cfg, nil
}

// riskFor maps the operator's declared grade, defaulting to network.
func riskFor(s ServerConfig) tools.Risk {
	switch strings.ToLower(strings.TrimSpace(s.Risk)) {
	case "read":
		return tools.RiskRead
	case "write":
		return tools.RiskWrite
	default:
		return tools.RiskNetwork
	}
}

// Attach connects every configured server and registers its tools into the
// registry, namespaced <server>_<tool>. Connections that fail are skipped
// with a logged reason (a broken MCP server must not kill the run); the
// count of attached tools is returned. ctx bounds the handshakes.
func Attach(ctx context.Context, reg *tools.Registry, cfgs []ServerConfig) (int, []string, error) {
	if reg == nil {
		return 0, nil, fmt.Errorf("mcp: nil registry")
	}
	attached := 0
	var notes []string
	for _, cfg := range cfgs {
		name := strings.TrimSpace(cfg.Name)
		if name == "" {
			notes = append(notes, "skip: unnamed server entry")
			continue
		}
		var client Client
		var err error
		switch strings.ToLower(strings.TrimSpace(cfg.Transport)) {
		case "stdio":
			client, err = NewStdio(ctx, cfg.Command, cfg.Args, cfg.Env)
		case "http", "https":
			client, err = NewHTTP(ctx, cfg.URL, cfg.Headers)
		default:
			notes = append(notes, fmt.Sprintf("skip %s: unknown transport %q", name, cfg.Transport))
			continue
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("skip %s: %v", name, err))
			continue
		}
		defs, err := client.ListTools(ctx)
		if err != nil {
			_ = client.Close()
			notes = append(notes, fmt.Sprintf("skip %s: list tools: %v", name, err))
			continue
		}
		allow := map[string]bool{}
		for _, t := range cfg.AllowedTools {
			allow[t] = true
		}
		registered := 0
		for _, def := range defs {
			if len(cfg.AllowedTools) > 0 && !allow[def.Name] {
				continue
			}
			adapter := &RemoteTool{
				Client: client, Server: name, Def: def,
				ToolRisk: riskFor(cfg),
			}
			if err := reg.Register(adapter, true); err != nil {
				notes = append(notes, fmt.Sprintf("skip %s_%s: %v", name, def.Name, err))
				continue
			}
			registered++
		}
		attached += registered
		notes = append(notes, fmt.Sprintf("attached %s: %d tool(s)", name, registered))
	}
	return attached, notes, nil
}

// RemoteTool adapts one MCP tool to the registry.
type RemoteTool struct {
	Client   Client
	Server   string
	Def      ToolDef
	ToolRisk tools.Risk
}

func (t *RemoteTool) Name() string {
	// Namespaced: <server>_<tool>, sanitized.
	n := sanitizeName(t.Server) + "_" + sanitizeName(t.Def.Name)
	return n
}

func (t *RemoteTool) Risk() tools.Risk { return t.ToolRisk }

func (t *RemoteTool) Summary() string {
	if t.Def.Description != "" {
		return fmt.Sprintf("[mcp:%s] %s", t.Server, firstLineOf(t.Def.Description))
	}
	return fmt.Sprintf("[mcp:%s] remote tool %s", t.Server, t.Def.Name)
}

func (t *RemoteTool) Describe() json.RawMessage {
	if len(t.Def.InputSchema) > 0 {
		return t.Def.InputSchema
	}
	return json.RawMessage(`{"type":"object"}`)
}

func (t *RemoteTool) Run(ctx context.Context, env *tools.Env, raw json.RawMessage) (*tools.Result, error) {
	args := raw
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	out, err := t.Client.CallTool(ctx, t.Def.Name, args)
	if err != nil {
		return nil, fmt.Errorf("mcp %s: %w", t.Server, err)
	}
	if len(out) > 32*1024 {
		out = out[:32*1024] + "\n…(truncated)"
	}
	return &tools.Result{Summary: fmt.Sprintf("mcp %s/%s -> %d chars", t.Server, t.Def.Name, len(out)), Output: []byte(out)}, nil
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

func firstLineOf(s string) string {
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	if len(s) > 200 {
		s = s[:197] + "…"
	}
	return s
}
