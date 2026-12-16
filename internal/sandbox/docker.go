package sandbox

// Docker backend: one disposable container per execution via the docker
// CLI. No daemon SDK — the CLI is the stable surface across Docker Desktop,
// Engine and Podman's compatibility shim.

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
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

	args := d.runArgs(spec, image)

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
	if ctx.Err() != nil {
		res.ExitCode = -1
		res.Stderr = append(res.Stderr, []byte("\nsandbox: timed out after "+spec.Timeout.String())...)
		return res, nil
	}
	return nil, fmt.Errorf("sandbox: docker run: %w", err)
}

// runArgs assembles the `docker run` argument vector. Pure, so the hardening
// flags are unit-testable without a daemon.
func (d *Docker) runArgs(spec *Spec, image string) []string {
	args := []string{"run", "--rm",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "256",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
	}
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
		// network — no gateway, no DNS to the outside — and reaches the
		// outside world only through the proxy sidecar, which enforces the
		// allowlist + DNS pinning and writes the audit file. A tool that
		// ignores HTTP_PROXY still has no route out.
		args = append(args, "--network", spec.Network)
		args = append(args,
			"-e", "HTTP_PROXY="+spec.ProxyAddr,
			"-e", "HTTPS_PROXY="+spec.ProxyAddr,
			"-e", "NO_PROXY=localhost,127.0.0.1,"+spec.ProxyHost())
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
