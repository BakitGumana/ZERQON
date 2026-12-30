package sandbox

// Docker backend: one disposable container per execution via the docker
// CLI. No daemon SDK - the CLI is the stable surface across Docker Desktop,
// Engine and Podman's compatibility shim.

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// (strings is used by runArgs/ProxyHost)

// Docker runs specs with `docker run --rm`. The container is always
// ephemeral, always capability-dropped, and gets only the sealed env.
type Docker struct {
	// Bin overrides the docker binary (tests). Empty = "docker".
	Bin string
	// Memory / CPUs limits ("512m", "1.5"). Empty = engine defaults.
	Memory string
	CPUs   string
	// Image fallback when a spec carries none (e.g. zerqon-worker:dev).
	DefaultImage string
}

// NewDocker returns the docker backend.
func NewDocker() *Docker { return &Docker{} }

func (d *Docker) Name() string { return "docker" }

func (d *Docker) bin() string {
	if d.Bin != "" {
		return d.Bin
	}
	return "docker"
}

// Ping verifies the daemon answers and the default image exists.
func (d *Docker) Ping(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, d.bin(), "version", "--format", "{{.Server.Version}}").CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox: docker daemon: %v: %s", err, strings.TrimSpace(string(out)))
	}
	image := d.DefaultImage
	if image == "" {
		return nil
	}
	if err := exec.CommandContext(ctx, d.bin(), "image", "inspect", image).Run(); err != nil {
		return fmt.Errorf("sandbox: worker image %s missing (docker pull %s)", image, image)
	}
	return nil
}

// ImageExists reports whether a docker image is present locally.
func (d *Docker) ImageExists(ctx context.Context, image string) bool {
	return exec.CommandContext(ctx, d.bin(), "image", "inspect", image).Run() == nil
}

// BuildImage builds one image from a Dockerfile inside a build context.
func (d *Docker) BuildImage(ctx context.Context, image, dockerfile, buildCtx string) error {
	out, err := exec.CommandContext(ctx, d.bin(), "build", "-q", "-t", image, "-f", dockerfile, buildCtx).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox: image build: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// execCounter disambiguates two execs of one task landing on the same
// nanosecond (Windows clock resolution makes that a real case).
var execCounter atomic.Int64

// execContainerName derives the unique per-exec container name. The name is
// what makes a timed-out exec killable: `docker run` without -d does NOT
// stop the container when its attached CLI client is killed, so cleanup
// must address the container directly.
func execContainerName(spec *Spec) string {
	var b strings.Builder
	b.WriteString("zerqon-exec-")
	for _, r := range strings.ToLower(spec.TaskID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 24 {
			break
		}
	}
	fmt.Fprintf(&b, "-%d-%d", time.Now().UnixNano(), execCounter.Add(1))
	return b.String()
}

// Exec runs one spec in a fresh container.
func (d *Docker) Exec(ctx context.Context, spec *Spec) (*Result, error) {
	if err := Validate(spec); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	image := spec.Image
	if image == "" {
		image = d.DefaultImage
	}
	if image == "" {
		return nil, fmt.Errorf("sandbox: no image for exec")
	}

	name := execContainerName(spec)
	args := d.runArgsNamed(spec, image, name)

	start := time.Now()
	cmd := exec.CommandContext(ctx, d.bin(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	duration := time.Since(start)

	res := &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Duration: duration}
	if err == nil {
		res.ExitCode = 0
		return res, nil
	}
	var ee *exec.ExitError
	if asExit(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	// Non-exit failure (start error) or ctx done: the CLI died without
	// necessarily stopping the container. Remove it by name - a timed-out
	// or failed exec must never leave a running orphan behind (validate
	// caps the timeout at 30m, so nothing legitimately outlives this).
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cleanupCancel()
	_ = d.remove(cleanupCtx, name)
	if ctx.Err() != nil {
		res.ExitCode = -1
		res.Stderr = append(res.Stderr, []byte("\nsandbox: timed out after "+spec.Timeout.String())...)
		return res, nil
	}
	return nil, fmt.Errorf("sandbox: docker run: %w", err)
}

// remove force-removes one container by ID or name.
func (d *Docker) remove(ctx context.Context, id string) error {
	return exec.CommandContext(ctx, d.bin(), "rm", "-f", id).Run()
}

// SweepStale removes exec containers left behind by crashed runs: anything
// carrying the exec name prefix that has EXITED (daemon-restart stragglers
// --rm never collected) or that has been running longer than olderThan (no
// exec legitimately outlives the 30m ceiling - a container that has means
// its owning panel died mid-run). Best effort; returns removed IDs.
func (d *Docker) SweepStale(ctx context.Context, olderThan time.Duration) []string {
	out, err := exec.CommandContext(ctx, d.bin(), "ps", "-a",
		"--filter", "name=zerqon-exec-",
		"--format", "{{.ID}}").CombinedOutput()
	if err != nil {
		return nil // no daemon: nothing to sweep
	}
	var removed []string
	for _, id := range strings.Fields(string(out)) {
		insp, err := exec.CommandContext(ctx, d.bin(), "inspect", id,
			"--format", "{{.State.Running}} {{.State.StartedAt}}").CombinedOutput()
		if err != nil {
			continue
		}
		fields := strings.Fields(string(insp))
		if len(fields) != 2 {
			continue
		}
		running := fields[0] == "true"
		started, perr := time.Parse(time.RFC3339, fields[1])
		if !running || (perr == nil && time.Since(started) > olderThan) {
			if d.remove(ctx, id) == nil {
				removed = append(removed, id)
			}
		}
	}
	return removed
}

// runArgs assembles the `docker run` argument vector. Pure, so the hardening
// flags are unit-testable without a daemon.
func (d *Docker) runArgs(spec *Spec, image string) []string {
	return d.runArgsNamed(spec, image, "")
}

// runArgsNamed is runArgs with the per-exec container name placed among the
// docker flags. The name MUST precede the image: anything after the image
// is the container's argv, and appending "--name <id>" there hands the
// target tool an unknown flag (observed live: ffuf/subfinder/httpx all
// failed with "flag provided but not defined: -name").
func (d *Docker) runArgsNamed(spec *Spec, image, name string) []string {
	args := []string{"run", "--rm"}
	if name != "" {
		args = append(args, "--name", name)
	}
	args = append(args,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "256",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
	)
	if spec.User != "" {
		args = append(args, "--user", spec.User)
	}
	if d.Memory != "" {
		args = append(args, "--memory", d.Memory)
	}
	if d.CPUs != "" {
		args = append(args, "--cpus", d.CPUs)
	}
	switch spec.Net {
	case NetNone:
		args = append(args, "--network", "none")
	case NetAllowlist:
		// Enforced egress (A2): the worker rides the task's INTERNAL docker
		// network - no gateway, no DNS to the outside - and reaches the
		// outside world only through the proxy sidecar, which enforces the
		// allowlist + never-list + DNS pinning and writes the audit file.
		// A tool that ignores HTTP_PROXY still has no route out.
		args = append(args, "--network", spec.Network)
		args = append(args,
			"-e", "HTTP_PROXY="+spec.ProxyAddr,
			"-e", "HTTPS_PROXY="+spec.ProxyAddr)
		if spec.SocksProxy != "" {
			// The second leg for tools that ignore HTTP_PROXY: raw-socket
			// scanners dial through SOCKS5 and land in the same policy.
			args = append(args, "-e", "ALL_PROXY="+spec.SocksProxy)
		}
		args = append(args, "-e", "NO_PROXY=localhost,127.0.0.1,"+spec.ProxyHost())
	case NetOpen:
		// Dev escape hatch (ZERQON_WORKER_NET=open): the worker rides the
		// default Docker bridge with no proxy. Loudly warned by the runner.
	}
	for k, v := range spec.Env {
		args = append(args, "-e", k+"="+v)
	}
	for _, m := range spec.Mounts {
		suffix := ""
		if m.ReadOnly {
			suffix = ":ro"
		}
		args = append(args, "-v", m.Host+":"+m.Container+suffix)
	}
	if spec.WorkDir != "" {
		args = append(args, "-w", spec.WorkDir)
	}
	for k, v := range spec.Labels {
		args = append(args, "--label", k+"="+v)
	}
	args = append(args, image)
	args = append(args, spec.Argv...)
	return args
}

// ProxyHost is the proxy address without the scheme (NO_PROXY form).
func (s *Spec) ProxyHost() string {
	addr := s.ProxyAddr
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimPrefix(addr, "https://")
	return addr
}

func asExit(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}
