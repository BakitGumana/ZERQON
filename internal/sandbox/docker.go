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
		// Egress flows only through the task's egress proxy: the container
		// gets the proxy injected as env and nothing else. The proxy itself
		// enforces the allowlist + DNS pinning; if it is unreachable, egress
		// fails closed.
		args = append(args,
			"-e", "HTTP_PROXY="+spec.ProxyAddr,
			"-e", "HTTPS_PROXY="+spec.ProxyAddr,
			"-e", "NO_PROXY=localhost,127.0.0.1")
	case NetOpen:
		// Operator decision (2026-12): workers ride the default Docker
		// bridge — no network flags. The egress allowlist proxy remains
		// available (NetAllowlist + cmd/zerqon-egress-proxy) for operators
		// who want it back.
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
	args = append(args, image)
	args = append(args, spec.Argv...)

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

func asExit(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}
