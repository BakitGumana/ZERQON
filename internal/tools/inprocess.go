package tools

// The in-process boundary (phase 5 wiring, first consumed by the chat
// stack): policy.SandboxRunner over the registry's declared in-process
// tools. HTTP, files, webfetch and ask_operator execute as plain function
// calls - they are request/file operations, not process execution - but
// they still arrive HERE only after the pipeline's gates, and their output
// is framed by the pipeline afterwards (invariant 9). Command-shaped tools
// never touch this runner: they go to the sandbox (invariant 8).

import (
	"context"
	"fmt"

	"github.com/BakitGumana/zerqon/internal/policy"
)

// InProcessRunner adapts the registry to the pipeline's in-process lane.
type InProcessRunner struct {
	Reg *Registry
	Env *Env
}

// Exec implements policy.SandboxRunner.
func (r *InProcessRunner) Exec(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
	if r == nil || r.Reg == nil {
		return nil, fmt.Errorf("tools: no in-process registry wired")
	}
	if req == nil || req.Call == nil {
		return nil, fmt.Errorf("tools: nil call")
	}
	entry, ok := r.Reg.Get(req.Call.Tool)
	if !ok {
		return nil, fmt.Errorf("tools: unknown tool %q", req.Call.Tool)
	}
	if !entry.InProcess {
		return nil, fmt.Errorf("tools: %q is command-shaped and must run in the sandbox", req.Call.Tool)
	}
	res, err := entry.Tool.Run(ctx, r.Env, req.Call.Args)
	if err != nil {
		return nil, err
	}
	return &policy.ExecOutcome{
		Output:      res.Output,
		Summary:     res.Summary,
		ExitCode:    0,
		Status:      res.Status,
		TrafficID:   res.TrafficID,
		Tokens:      res.Tokens,
		TimingBytes: res.TimingBytes,
	}, nil
}
