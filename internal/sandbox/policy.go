package sandbox

// The policy adapter: `policy.SandboxRunner` implemented over a Backend, so
// the pipeline's step 5 is a real container execution, never an in-process
// call. Command-shaped calls only - HTTP tools execute in-process through
// the traffic pipeline but are still command-free (invariant 8 covers
// process execution).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/egress"
	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// PolicyRunner adapts a Backend to the pipeline.
type PolicyRunner struct {
	Backend   Backend
	Image     string        // worker image
	TaskRoot  string        // data/sandbox/tasks; per-task dir is mounted at /task
	ProxyAddr string        // egress proxy for NetAllowlist
	Network   string        // docker network for NetAllowlist (A2: task-internal)
	Net       NetMode       // default NetAllowlist (operator decision, A2)
	Timeout   time.Duration // default 5m
	// Warn receives posture downgrades (e.g. egress sidecar unavailable).
	// Nil = stderr.
	Warn func(msg string)

	egress *egress.Task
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
		net = NetAllowlist
	}
	if net == NetAllowlist && (r.ProxyAddr == "" || r.Network == "") {
		// Fail closed: an enforced posture without its boundary is a
		// posture lie. EnforceEgress normally wires both before the run.
		return nil, fmt.Errorf("sandbox: allowlist posture needs EnforceEgress (proxy + internal network) — set ZERQON_WORKER_NET=open to opt out")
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
		Network:   r.Network,
		Mounts:    []Mount{{Host: taskDir, Container: "/task"}},
		User:      "65534:65534", // nobody: the worker never runs as root
		Labels:    map[string]string{"zerqon.task": req.TaskID},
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

// EnforceEgress brings up the task's egress boundary when the posture is
// NetAllowlist (the default). It is the single call every tier makes before
// its first sandboxed command; the runner then carries the proxy address and
// the internal network on every spec.
//
// If the sidecar image cannot be built, the posture downgrades to NetOpen
// with a loud warning — the warn posture the operator chose — unless
// ZERQON_EGRESS_ENFORCE=strict, which fails the run instead.
func (r *PolicyRunner) EnforceEgress(ctx context.Context, taskID string, allowlist []string) error {
	if r == nil || r.Net != NetAllowlist && r.Net != "" {
		return nil // posture is none/open: nothing to enforce
	}
	if r.ProxyAddr != "" && r.Network != "" {
		return nil // caller wired the boundary itself
	}
	m := egress.NewManager()
	t, err := m.Start(ctx, taskID, allowlist)
	if err != nil {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("ZERQON_EGRESS_ENFORCE")), "strict") {
			return fmt.Errorf("sandbox: egress enforcement required: %w", err)
		}
		r.warn("egress enforcement unavailable — workers run on the open bridge for this task: " + err.Error() +
			" (build the sidecar image, or keep this posture with ZERQON_WORKER_NET=open)")
		r.Net = NetOpen
		return nil
	}
	r.egress = t
	r.Network = t.Network
	r.ProxyAddr = t.Addr
	return nil
}

// CloseEgress tears down the task's proxy sidecar and internal network.
// Safe to call when EnforceEgress was never called.
func (r *PolicyRunner) CloseEgress() {
	if r == nil || r.egress == nil {
		return
	}
	m := egress.NewManager()
	m.Close(r.egress.ID)
	r.egress = nil
}

// EgressAuditPath reports the task's egress audit file, or "" when the
// boundary is not enforced. The console reads it for the egress view.
func (r *PolicyRunner) EgressAuditPath() string {
	if r == nil || r.egress == nil {
		return ""
	}
	return filepath.Join("data", "sandbox", "audit", r.egress.ID, "egress.jsonl")
}

func (r *PolicyRunner) warn(msg string) {
	if r.Warn != nil {
		r.Warn(msg)
		return
	}
	fmt.Fprintln(os.Stderr, "sandbox: "+msg)
}

// PolicyRunnerFromEnv builds the pipeline's command runner from
// ZERQON_SANDBOX: "required" (default) wires the Docker backend, "off" is
// the loud dev escape hatch (every Exec fails with ErrDisabled, deny
// closed). The worker image comes from ZERQON_WORKER_IMAGE (default
// zerqon-worker:dev — the offensive tool tier's image, see
// containers/worker/Dockerfile). The docker default keeps chat/engine tools
// honest on a machine with the daemon up and failing loudly where it is not.
func PolicyRunnerFromEnv() *PolicyRunner {
	if ModeFromEnv() == ModeOff {
		return &PolicyRunner{}
	}
	return &PolicyRunner{
		Backend:  NewDocker(),
		TaskRoot: "data/sandbox/tasks",
		Image:    WorkerImageFromEnv(),
		Net:      WorkerNetFromEnv(),
	}
}

// WorkerImageFromEnv resolves the sandbox image name: ZERQON_WORKER_IMAGE,
// falling back to zerqon-worker:dev (the same default zerqon-runner and the
// selftest command carry).
func WorkerImageFromEnv() string {
	if img := strings.TrimSpace(os.Getenv("ZERQON_WORKER_IMAGE")); img != "" {
		return img
	}
	return "zerqon-worker:dev"
}

// WorkerNetFromEnv resolves the worker network posture: ZERQON_WORKER_NET
// ("none" | "allowlist" | "open"). Default is ALLOWLIST (governance A2):
// workers ride a task-internal network and egress only through the proxy
// sidecar (sandbox.EnforceEgress). "open" is the loud dev escape hatch
// (bridge, no proxy); "none" is the air-gapped posture.
func WorkerNetFromEnv() NetMode {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERQON_WORKER_NET"))) {
	case "none":
		return NetNone
	case "open":
		return NetOpen
	default:
		return NetAllowlist
	}
}
