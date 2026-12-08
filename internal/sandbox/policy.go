package sandbox

// The policy adapter: `policy.SandboxRunner` implemented over a Backend, so
// the pipeline's step 5 is a real container execution, never an in-process
// call. Command-shaped calls only - HTTP tools execute in-process through
// the traffic pipeline but are still command-free (invariant 8 covers
// process execution).

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// PolicyRunner adapts a Backend to the pipeline.
type PolicyRunner struct {
	Backend   Backend
	Image     string        // worker image
	TaskRoot  string        // data/sandbox/tasks; per-task dir is mounted at /task
	ProxyAddr string        // egress proxy for NetAllowlist
	Net       NetMode       // default NetNone
	Timeout   time.Duration // default 5m
}

// Exec implements policy.SandboxRunner.
func (r *PolicyRunner) Exec(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
	if r == nil || r.Backend == nil {
		return nil, ErrDisabled
	}
	if req == nil || req.Call == nil || len(req.Call.Command) == 0 {
		return nil, fmt.Errorf("sandbox: tool %q has no command shape (HTTP tools run through the traffic pipeline)", req.Call.Tool)
	}
	net := r.Net
	if net == "" {
		net = NetNone
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	taskDir := filepath.Join(r.TaskRoot, req.TaskID)
	spec := &Spec{
		TaskID:    req.TaskID,
		IntentID:  req.IntentID,
		Image:     r.Image,
		Argv:      req.Call.Command,
		Env:       map[string]string{"ZERQON_TASK": req.TaskID, "ZERQON_INTENT": req.IntentID},
		WorkDir:   "/task",
		Timeout:   timeout,
		Net:       net,
		ProxyAddr: r.ProxyAddr,
		Mounts:    []Mount{{Host: taskDir, Container: "/task"}},
		User:      "65534:65534", // nobody: the worker never runs as root
	}
	res, err := r.Backend.Exec(ctx, spec)
	if err != nil {
		return nil, err
	}
	return &policy.ExecOutcome{
		Output:   append(append([]byte{}, res.Stdout...), res.Stderr...),
		ExitCode: res.ExitCode,
	}, nil
}

// PolicyRunnerFromEnv builds the pipeline's command runner from
// ZERQON_SANDBOX: "required" (default) wires the Docker backend, "off" is
// the loud dev escape hatch (every Exec fails with ErrDisabled, deny
// closed). The docker default keeps chat/engine tools honest on a machine
// with the daemon up and failing loudly where it is not.
func PolicyRunnerFromEnv() *PolicyRunner {
	if ModeFromEnv() == ModeOff {
		return &PolicyRunner{}
	}
	return &PolicyRunner{Backend: NewDocker(), TaskRoot: "data/sandbox/tasks"}
}
