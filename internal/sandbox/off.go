package sandbox

import (
	"context"
	"fmt"
	"os"
	"time"
)

// Off is the loud dev-only backend: commands run on the HOST, unsandboxed.
// It refuses to start unless the operator exported ZERQON_SANDBOX=off, and
// every call warns so the dev console can surface the posture.
type Off struct {
	warned bool
}

// NewOff returns the escape-hatch backend after re-verifying the env.
func NewOff() (*Off, error) {
	if ModeFromEnv() != ModeOff {
		return nil, fmt.Errorf("sandbox: the off backend requires ZERQON_SANDBOX=off (it runs agent commands on the host)")
	}
	fmt.Fprintln(os.Stderr, `
=======================================================================
 WARNING: ZERQON_SANDBOX=off — agent commands run ON THIS HOST, with
 the panel's own privileges, with no isolation. Never use against a
 target you do not fully trust, and never in production.
=======================================================================`)
	return &Off{}, nil
}

func (o *Off) Name() string { return "off" }

func (o *Off) Ping(ctx context.Context) error { return nil }

// Exec runs the argv in-process on the host, loudly.
func (o *Off) Exec(ctx context.Context, spec *Spec) (*Result, error) {
	if err := Validate(spec); err != nil {
		return nil, err
	}
	if !o.warned {
		fmt.Fprintf(os.Stderr, "sandbox=off: executing on host: %s\n", joinArgv(spec.Argv))
	}
	start := time.Now()
	res, err := execHost(ctx, spec)
	if err == nil {
		res.Duration = time.Since(start)
	}
	return res, err
}
