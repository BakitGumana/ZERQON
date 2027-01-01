package sandbox

// The policy adapter: `policy.SandboxRunner` implemented over a Backend, so
// the pipeline's step 5 is a real container execution, never an in-process
// call. Command-shaped calls only - HTTP tools execute in-process through
// the traffic pipeline but are still command-free (invariant 8 covers
// process execution).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/policy"
)

// ErrNoEgress is returned when a live egress change reaches a runner with
// no enforced boundary (open/none posture): the console refuses instead of
// pretending the policy changed.
var ErrNoEgress = errors.New("sandbox: no egress boundary is enforced for this task")

// NewDefaultBackend resolves the exec backend for the tiers that always
// want one (exploiter, v2 runtime): the remote runner when
// ZERQON_RUNNER_URL is set (the compose sandbox - the console container has
// no daemon of its own), the local docker daemon otherwise. The
// ZERQON_SANDBOX=off escape hatch does NOT apply here: those tiers fail
// closed on their own when no backend answers.
func NewDefaultBackend() Backend {
	if url := strings.TrimSpace(os.Getenv("ZERQON_RUNNER_URL")); url != "" {
		return NewRunnerClient(url, os.Getenv("ZERQON_RUNNER_TOKEN"))
	}
	return NewDocker()
}

// PolicyRunner adapts a Backend to the pipeline.
type PolicyRunner struct {
	Backend   Backend
	Image     string        // worker image
	TaskRoot  string        // data/sandbox/tasks; per-task dir is mounted at /task
	ProxyAddr string        // egress proxy for NetAllowlist
	SocksAddr string        // SOCKS5 leg of the same proxy (empty = off)
	Network   string        // docker network for NetAllowlist (A2: task-internal)
	Net       NetMode       // default NetAllowlist (operator decision, A2)
	Timeout   time.Duration // default 5m
	// ScratchID names the mounted task dir for requests that carry no
	// TaskID (console chat: its records must keep a NULL task). Empty =
	// such requests are refused.
	ScratchID string
	// Warn receives posture downgrades (e.g. egress sidecar unavailable).
	// Nil = stderr.
	Warn func(msg string)
	// NewEgressManager overrides the manager constructor (tests wire a
	// fake CLI runner here). Nil = egress.NewManager.
	NewEgressManager func() *egress.Manager

	egress    *egress.Task
	onceImg   sync.Once
	imgKnown  bool      // image verified (present or built) this process
	sweepOnce sync.Once // stale-worker sweep runs once per process
}

// Exec implements policy.SandboxRunner.
func (r *PolicyRunner) Exec(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
	if r == nil || r.Backend == nil {
		return nil, ErrDisabled
	}
	if req == nil || req.Call == nil || len(req.Call.Command) == 0 {
		return nil, fmt.Errorf("sandbox: tool %q has no command shape (HTTP tools run through the traffic pipeline)", req.Call.Tool)
	}
	// The task dir IS the mount boundary: a TaskID carrying path structure
	// would bind-mount an arbitrary host directory into the worker
	// (filepath.Join does not protect - it happily joins "..\..\etc").
	// Callers sanitize their ids; the boundary ENFORCES it - reject
	// anything that is not a bare id, never rewrite silently (a rewritten
	// id would mount a DIFFERENT directory than the caller recorded).
	taskID := req.TaskID
	if taskID == "" {
		taskID = r.ScratchID
	}
	if err := validTaskID(taskID); err != nil {
		return nil, err
	}
	if target := loopbackTarget(req.Call.Command); target != "" {
		return nil, fmt.Errorf("sandbox: %s runs in a container, where %s is the container itself and not the target, so nothing would be tested. Use http or batch_probe: they run on the operator's machine and reach it", req.Call.Tool, target)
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
	taskDir := filepath.Join(r.TaskRoot, taskID)
	// Windows: docker rejects a backslash RELATIVE path as a volume name
	// ("data\sandbox\tasks" -> invalid characters); an absolute
	// forward-slash path is a valid bind mount on every platform.
	if abs, aerr := filepath.Abs(taskDir); aerr == nil {
		taskDir = filepath.ToSlash(abs)
	}
	spec := &Spec{
		TaskID:     taskID,
		IntentID:   req.IntentID,
		Image:      r.Image,
		Argv:       audibleArgv(req.Call.Command),
		Env:        map[string]string{"ZERQON_TASK": taskID, "ZERQON_INTENT": req.IntentID},
		WorkDir:    "/task",
		Timeout:    timeout,
		Net:        net,
		ProxyAddr:  r.ProxyAddr,
		SocksProxy: r.SocksAddr,
		Network:    r.Network,
		Mounts:     []Mount{{Host: taskDir, Container: "/task"}},
		User:       "65534:65534", // nobody: the worker never runs as root
		Labels:     map[string]string{"zerqon.task": taskID},
	}
	res, err := r.Backend.Exec(ctx, spec)
	if err != nil {
		return nil, err
	}
	output, exit := describeScan(req.Call.Command, res.Stdout, res.Stderr, res.ExitCode)
	return &policy.ExecOutcome{Output: output, ExitCode: exit}, nil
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
			_ = os.RemoveAll(tmp)
			return preferred, func() {}
		}
	}
	return tmp, func() { _ = os.RemoveAll(tmp) }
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
// its first sandboxed command; the runner then carries the proxy address
// and the internal network on every spec.
//
// It FAILS CLOSED: when the boundary cannot be built, the run errors out.
// The previous default downgraded to the open bridge with a warning -
// which silently handed LLM-chosen commands full network access exactly
// when the machine was least healthy. The downgrade still exists, but the
// operator has to name it: ZERQON_EGRESS_ENFORCE=open. "strict" is the
// explicit spelling of the default.
func (r *PolicyRunner) EnforceEgress(ctx context.Context, taskID string, allowlist []string) error {
	if r == nil || r.Net != NetAllowlist && r.Net != "" {
		return nil // posture is none/open: nothing to enforce
	}
	if r.ProxyAddr != "" && r.Network != "" {
		return nil // caller wired the boundary itself
	}
	// A crashed run leaves its exec containers behind. Sweep the stale
	// ones once per process, before this run adds more.
	r.sweepStale(ctx)
	m := r.egressManager()
	t, err := m.Start(ctx, taskID, allowlist)
	if err != nil {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("ZERQON_EGRESS_ENFORCE")), "open") {
			r.warn("EGRESS ENFORCEMENT UNAVAILABLE - WORKERS RUN ON THE OPEN BRIDGE FOR THIS TASK: " + err.Error() +
				" (downgrade explicitly allowed by ZERQON_EGRESS_ENFORCE=open; build the sidecar image to restore enforcement)")
			r.Net = NetOpen
			return nil
		}
		return fmt.Errorf("sandbox: egress enforcement failed, refusing to run workers (fail-closed; set ZERQON_EGRESS_ENFORCE=open to allow a loud downgrade): %w", err)
	}
	r.egress = t
	r.Network = t.Network
	r.ProxyAddr = t.Addr
	r.SocksAddr = t.Socks
	return nil
}

func (r *PolicyRunner) egressManager() *egress.Manager {
	if r.NewEgressManager != nil {
		return r.NewEgressManager()
	}
	return egress.NewManager()
}

// sweepStale removes exec containers orphaned by crashed runs, once per
// process. No exec legitimately outlives the 30m ceiling (Validate caps
// it), so anything running beyond 2h belongs to a dead panel.
func (r *PolicyRunner) sweepStale(ctx context.Context) {
	r.sweepOnce.Do(func() {
		d, ok := r.Backend.(*Docker)
		if !ok {
			return
		}
		sweepCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if removed := d.SweepStale(sweepCtx, 2*time.Hour); len(removed) > 0 {
			r.warn(fmt.Sprintf("swept %d stale sandbox worker(s) left by crashed runs", len(removed)))
		}
	})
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

// RevokeAllowed walks back one allowlist entry on the LIVE boundary (the
// sidecar is rebuilt with the smaller list). ErrNoEgress when no boundary
// is enforced: the console refuses instead of pretending.
func (r *PolicyRunner) RevokeAllowed(entry string) error {
	if r == nil || r.egress == nil {
		return ErrNoEgress
	}
	return r.egress.RevokeAllowed(entry)
}

// AddDenied appends one deny rule to the LIVE boundary (a deny beats the
// allowlist, so one host can be walled off under an approved wildcard).
func (r *PolicyRunner) AddDenied(entry string) error {
	if r == nil || r.egress == nil {
		return ErrNoEgress
	}
	return r.egress.AddDenied(entry)
}

// Allowlist returns the live boundary's current allowlist, or nil.
func (r *PolicyRunner) Allowlist() []string {
	if r == nil || r.egress == nil {
		return nil
	}
	return r.egress.Allowlist()
}

// AllowEgress widens the LIVE boundary's allowlist by one entry (the grant
// side of live control: an operator approval covering a host the seed
// allowlist did not name). ErrNoEgress when no boundary is enforced - an
// open posture needs no grant, and a none posture has nothing to grant.
func (r *PolicyRunner) AllowEgress(entry string) error {
	if r == nil || r.egress == nil {
		return ErrNoEgress
	}
	return r.egress.AddAllowed(entry)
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
// zerqon-worker:dev - the offensive tool tier's image, see
// containers/worker/Dockerfile). The docker default keeps chat/engine tools
// honest on a machine with the daemon up and failing loudly where it is not.
func PolicyRunnerFromEnv() *PolicyRunner {
	if ModeFromEnv() == ModeOff {
		return &PolicyRunner{}
	}
	return &PolicyRunner{
		Backend:  &Docker{Memory: WorkerMemoryFromEnv(), CPUs: WorkerCPUsFromEnv()},
		TaskRoot: "data/sandbox/tasks",
		Image:    WorkerImageFromEnv(),
		Net:      WorkerNetFromEnv(),
	}
}

// WorkerMemoryFromEnv resolves the worker's memory limit from
// ZERQON_WORKER_MEMORY (docker units: "512m", "2g", ...). The default is
// 2g - the resource twin of the pids limit: an LLM-chosen command must not
// be able to starve the machine it runs on. Values are clamped to
// [512m, 32g]; junk logs a warning and keeps the default.
func WorkerMemoryFromEnv() string {
	const def = "2g"
	raw := strings.TrimSpace(os.Getenv("ZERQON_WORKER_MEMORY"))
	if raw == "" {
		return def
	}
	bytes, ok := parseDockerMemory(raw)
	if !ok {
		warnEnv("invalid ZERQON_WORKER_MEMORY %q - keeping %s", raw, def)
		return def
	}
	if bytes < 512<<20 {
		warnEnv("ZERQON_WORKER_MEMORY %s is below the 512m floor - clamping", raw)
		return "512m"
	}
	if bytes > 32<<30 {
		warnEnv("ZERQON_WORKER_MEMORY %s is above the 32g ceiling - clamping", raw)
		return "32g"
	}
	return raw
}

// WorkerCPUsFromEnv resolves the worker's CPU limit from
// ZERQON_WORKER_CPUS ("1.5", "4"). Default 2; clamped to (0, 64].
func WorkerCPUsFromEnv() string {
	const def = "2"
	raw := strings.TrimSpace(os.Getenv("ZERQON_WORKER_CPUS"))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v <= 0 {
		warnEnv("invalid ZERQON_WORKER_CPUS %q - keeping %s", raw, def)
		return def
	}
	if v > 64 {
		warnEnv("ZERQON_WORKER_CPUS %s is above the 64 ceiling - clamping", raw)
		return "64"
	}
	return raw
}

// parseDockerMemory parses docker memory units ("512m", "2g", "1073741824",
// "2Gi"...) into bytes.
func parseDockerMemory(s string) (int64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	num := s
	switch {
	case strings.HasSuffix(s, "kib"):
		mult, num = 1<<10, s[:len(s)-3]
	case strings.HasSuffix(s, "mib"):
		mult, num = 1<<20, s[:len(s)-3]
	case strings.HasSuffix(s, "gib"):
		mult, num = 1<<30, s[:len(s)-3]
	case strings.HasSuffix(s, "kb"), strings.HasSuffix(s, "k"):
		mult, num = 1000, strings.TrimSuffix(strings.TrimSuffix(s, "b"), "k")
	case strings.HasSuffix(s, "mb"), strings.HasSuffix(s, "m"):
		mult, num = 1000*1000, strings.TrimSuffix(strings.TrimSuffix(s, "b"), "m")
	case strings.HasSuffix(s, "gb"), strings.HasSuffix(s, "g"):
		mult, num = 1000*1000*1000, strings.TrimSuffix(strings.TrimSuffix(s, "b"), "g")
	}
	v, err := strconv.ParseFloat(num, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return int64(v * float64(mult)), true
}

func warnEnv(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sandbox: "+format+"\n", args...)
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

// validTaskID enforces the mount boundary's id grammar: bare
// [A-Za-z0-9_-]+, bounded length. The callers (orchestrator, CLI) sanitize
// their ids before they get here; the boundary does not trust that - a
// model-influenced id with path structure must be REJECTED, not joined
// into an arbitrary host directory.
func validTaskID(id string) error {
	if id == "" {
		return fmt.Errorf("sandbox: empty task id")
	}
	if len(id) > 128 {
		return fmt.Errorf("sandbox: task id too long (%d chars)", len(id))
	}
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("sandbox: task id %q contains %q - ids are [A-Za-z0-9_-]+", id, string(r))
		}
	}
	return nil
}
