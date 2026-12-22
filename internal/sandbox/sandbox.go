// Package sandbox is the execution boundary (invariant 8): agent commands
// run ONLY inside a disposable worker container, never in the panel process.
// Backends: docker (default), kube, off (loud dev-only escape hatch).
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Mode is the operator's sandbox posture.
type Mode string

const (
	ModeRequired Mode = "required" // default: no backend, no execution
	ModeOff      Mode = "off"      // loud dev-only escape hatch
)

// ErrDisabled is returned when the sandbox posture forbids execution.
var ErrDisabled = errors.New("sandbox: execution is disabled (ZERQON_SANDBOX=required with no backend)")

// NetMode is a spec's network posture.
type NetMode string

const (
	NetNone      NetMode = "none"      // no network at all
	NetAllowlist NetMode = "allowlist" // egress only through the task's proxy
	NetOpen      NetMode = "open"      // dev only
)

// Mount is one task-scoped bind mount.
type Mount struct {
	Host      string
	Container string
	ReadOnly  bool
}

// Spec is one sandboxed execution request.
type Spec struct {
	TaskID     string
	IntentID   string
	Image      string
	Argv       []string
	Env        map[string]string // SEALED: only these vars enter the container
	WorkDir    string
	Timeout    time.Duration
	Net        NetMode
	ProxyAddr  string // egress proxy for NetAllowlist
	SocksProxy string // SOCKS5 leg of the same egress proxy (empty = off)
	Network    string // docker network for NetAllowlist (the task's internal network)
	Mounts     []Mount
	User       string // e.g. "65534:65534"; empty = backend default (non-root)
	Labels     map[string]string
}

// Result is what a backend returns.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

// Backend runs specs inside an isolation boundary.
type Backend interface {
	Name() string
	Exec(ctx context.Context, spec *Spec) (*Result, error)
	// Ping verifies the backend is usable (daemon up, image present...).
	Ping(ctx context.Context) error
}

// ModeFromEnv reads ZERQON_SANDBOX (required by default).
func ModeFromEnv() Mode {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERQON_SANDBOX"))) {
	case "off":
		return ModeOff
	default:
		return ModeRequired
	}
}

// Validate enforces the spec's own safety rails before a backend sees it.
func Validate(spec *Spec) error {
	if spec == nil {
		return errors.New("sandbox: nil spec")
	}
	if len(spec.Argv) == 0 {
		return errors.New("sandbox: empty argv")
	}
	if len(spec.Argv) > 64 {
		return errors.New("sandbox: argv too long")
	}
	if spec.Image == "" {
		return errors.New("sandbox: no image")
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 5 * time.Minute
	}
	if spec.Timeout > 30*time.Minute {
		return fmt.Errorf("sandbox: timeout %s exceeds the 30m ceiling", spec.Timeout)
	}
	if spec.Net == "" {
		spec.Net = NetNone
	}
	if spec.Net == NetAllowlist && spec.ProxyAddr == "" {
		return errors.New("sandbox: allowlist network needs an egress proxy address")
	}
	for k := range spec.Env {
		if strings.ContainsAny(k, "\n\r=") {
			return fmt.Errorf("sandbox: invalid env key %q", k)
		}
	}
	return nil
}
