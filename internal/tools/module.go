package tools

// run_module: the exploiter's bridge to the 59 v1 modules. The deterministic
// checks (headers, session, exposed_files, jwt, ...) used to be locked
// inside the recon worker's server-side ladder - the campaign could not AIM
// one at an asset it discovered mid-pass. This tool exposes ONE module run
// through the same pipeline as every other tool (budget, rules, scope,
// trace, frame), with the orchestrator supplying the runner.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ModuleRunner runs ONE v1 module against the campaign target. The
// orchestrator wires it: settings (mode ceiling, session), the single-module
// registry, the finding sinks and the per-campaign invocation cap live
// there, next to the ladder that already does this.
type ModuleRunner interface {
	RunModule(ctx context.Context, module string) (summary string, err error)
}

// RunModuleTool exposes run_module to the exploiter tier.
type RunModuleTool struct {
	Runner ModuleRunner
}

func (t *RunModuleTool) Name() string { return "run_module" }
func (t *RunModuleTool) Risk() Risk   { return RiskNetwork }

func (t *RunModuleTool) Summary() string {
	return "run ONE deterministic scanner module (headers, session, exposed_files, jwt, cors, ssti, ...) against the campaign target and read its findings"
}

func (t *RunModuleTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "module": {"type": "string", "description": "exact module name, e.g. exposed_files, headers, session, jwt_deep, cors"}
  },
  "required": ["module"]
}`)
}

func (t *RunModuleTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		Module string `json:"module"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("run_module: args: %w", err)
	}
	a.Module = strings.ToLower(strings.TrimSpace(a.Module))
	if a.Module == "" {
		return nil, fmt.Errorf("run_module: module name is required")
	}
	if t == nil || t.Runner == nil {
		return nil, fmt.Errorf("run_module: no module runner wired in this tier")
	}
	summary, err := t.Runner.RunModule(ctx, a.Module)
	if err != nil {
		return nil, err
	}
	return &Result{Output: []byte(summary), Summary: summary}, nil
}
