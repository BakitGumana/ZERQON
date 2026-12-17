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
	"sync"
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

	egress   *egress.Task
	onceImg  sync.Once
	imgKnown bool // image verified (present or built) this process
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
		return nil, fmt.Errorf("sandbox: allowlist posture needs EnforceEgress (proxy + internal network) - set ZERQON_WORKER_NET=open to opt out")
	}
	// D2: the worker image must exist before the first exec. A missing
	// image is docker's exit-125 class; building once from containers/worker
	// removes that failure class entirely (the egress sidecar already
	// self-builds the same way). Posture checks come first: they fail
	// closed without touching the daemon.
	if err := r.ensureImage(ctx); err != nil {
		return nil, err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	taskDir := filepath.Join(r.TaskRoot, req.TaskID)
	// Windows: docker rejects a backslash RELATIVE path as a volume name
	// ("data\sandbox\tasks" -> invalid characters); an absolute
	// forward-slash path is a valid bind mount on every platform.
	if abs, aerr := filepath.Abs(taskDir); aerr == nil {
		taskDir = filepath.ToSlash(abs)
	}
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

// ensureImage verifies the worker image exists, building it from
// containers/worker once per process if it does not. The build takes
// minutes on a cold machine; progress rides the Warn channel so callers
// surface it instead of leaving a silent gap. Errors fail the call loudly
// (the chat tier's environment-failure path reports them as "unavailable").
func (r *PolicyRunner) ensureImage(ctx context.Context) error {
	r.onceImg.Do(func() {
		img := r.Image
		if img == "" {
			img = WorkerImageFromEnv()
		}
		// Auto-build is for the standard image names only: a runner wired
		// with a custom image in tests or exotic builds must not trigger a
		// real docker build inside a unit test.
		if img != WorkerImageFromEnv() {
			r.imgKnown = true
			return
		}
		if err := EnsureWorkerImage(ctx, r.warn); err != nil {
			r.warn("sandbox image build FAILED: bash/exec tools will refuse until 'docker build -t " + img + " -f " + workerDockerfileFor(img) + " .' succeeds (" + err.Error() + ")")
			return
		}
		r.imgKnown = true
		r.warn("sandbox image " + img + " built")
	})
	if !r.imgKnown {
		img := r.Image
		if img == "" {
			img = WorkerImageFromEnv()
		}
		return fmt.Errorf("sandbox: worker image %q is missing and could not be built - bash/exec tools refuse (http tools still work)", img)
	}
	return nil
}

// EnsureWorkerImage verifies the sandbox image exists, building it from
// containers/worker once if it does not. The build takes minutes on a cold
// machine; progress rides warn (nil-safe). Exported for the console's
// sandbox setup endpoint.
func EnsureWorkerImage(ctx context.Context, warn func(string)) error {
	img := WorkerImageFromEnv()
	dockerfile := workerDockerfileFor(img)
	d := &Docker{}
	if d.ImageExists(ctx, img) {
		return nil
	}
	if warn != nil {
		warn("sandbox image " + img + " missing - building from " + dockerfile + " (a few minutes on a cold machine)")
	}
	buildCtx := strings.TrimSpace(os.Getenv("ZERQON_SANDBOX_BUILDCTX"))
	if buildCtx == "" {
		buildCtx = "."
	}
	buildCtx, cancel := resolveBuildContext(buildCtx, dockerfile)
	defer cancel()
	if err := d.BuildImage(ctx, img, dockerfile, buildCtx); err != nil {
		return fmt.Errorf("worker image %s missing and the build failed: %w", img, err)
	}
	if warn != nil {
		warn("sandbox image " + img + " built")
	}
	return nil
}

// workerDockerfileFor picks the Dockerfile for a worker image name: the
// heavy tier has its own image definition (kali base, the AD/exploit
// suite). Any name carrying "heavy" maps to the heavy Dockerfile; the
// standard name keeps containers/worker.
func workerDockerfileFor(img string) string {
	if strings.Contains(strings.ToLower(img), "heavy") {
		return "containers/worker-heavy/Dockerfile"
	}
	return "containers/worker/Dockerfile"
}

// resolveBuildContext picks the docker build context for the worker image:
// the repo root by default (the panel's working directory), overridable via
// ZERQON_SANDBOX_BUILDCTX. The returned cancel releases a temp copy when
// the working directory is not a usable context (e.g. the console started
// elsewhere) - containers/ is copied in so the build works from anywhere.
func resolveBuildContext(preferred, dockerfile string) (string, func()) {
	if fi, err := os.Stat(filepath.Join(preferred, filepath.FromSlash(dockerfile))); err == nil && !fi.IsDir() {
		return preferred, func() {}
	}
	// Fall back to a temp context with just what the Dockerfile needs.
	tmp, err := os.MkdirTemp("", "zerqon-worker-ctx")
	if err != nil {
		return preferred, func() {}
	}
	for _, item := range []string{"containers", "go.mod", "go.sum", "cmd", "internal"} {
		if err := copyPath(filepath.Join(preferred, item), filepath.Join(tmp, item)); err != nil {
			os.RemoveAll(tmp)
			return preferred, func() {}
		}
	}
	return tmp, func() { os.RemoveAll(tmp) }
}

// copyPath copies one file or directory tree (best-effort, small trees).
func copyPath(src, dst string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, fi.Mode())
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && (e.Name() == "node_modules" || strings.HasPrefix(e.Name(), ".")) {
			continue
		}
		if err := copyPath(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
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
//
// It routes through the task's OWNING manager: a fresh Manager instance has
// an empty live map, so Close-by-id would silently no-op and leak the
// sidecar + network on every run end (observed: 22 leaked zerqon-egress
// containers across campaigns and test runs).
func (r *PolicyRunner) CloseEgress() {
	if r == nil || r.egress == nil {
		return
	}
	r.egress.Close()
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
