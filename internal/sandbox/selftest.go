package sandbox

// The startup isolation self-test (plan section 7): prove the boundary
// actually holds before any agent command may run. Any failed check fails
// closed; the off backend cannot pass it, which is exactly the point.

import (
	"context"
	"fmt"
	"strings"
)

// Check is one isolation probe's outcome.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// SelfTest runs the isolation battery through a backend.
type SelfTest struct {
	Backend Backend
	Image   string
}

// Run executes the checks. The host canary var names something the panel
// process exported; a correct container env must NOT contain it (sealed env),
// and the task mount must be the only readable host path.
func (st *SelfTest) Run(ctx context.Context, hostCanaryVar, hostCanaryValue string) ([]Check, error) {
	if st.Backend == nil {
		return nil, ErrDisabled
	}
	var checks []Check

	if err := st.Backend.Ping(ctx); err != nil {
		checks = append(checks, Check{Name: "daemon", OK: false, Detail: err.Error()})
		return checks, nil
	}
	checks = append(checks, Check{Name: "daemon", OK: true})

	// 1. Privilege drop: the worker must not run as root.
	res, err := st.Backend.Exec(ctx, &Spec{
		Image: st.Image, Argv: []string{"id", "-u"}, Env: map[string]string{},
		User: "65534:65534", Timeout: 60_000_000_000, Net: NetNone,
	})
	switch {
	case err != nil:
		checks = append(checks, Check{Name: "privilege_drop", OK: false, Detail: err.Error()})
	case nonZero(strings.TrimSpace(string(res.Stdout))):
		checks = append(checks, Check{Name: "privilege_drop", OK: true, Detail: "uid " + strings.TrimSpace(string(res.Stdout))})
	default:
		checks = append(checks, Check{Name: "privilege_drop", OK: false, Detail: "worker runs as root"})
	}

	// 2. Env sealing: only Spec.Env enters; the panel's own environment
	// (including our planted canary) must not leak.
	res, err = st.Backend.Exec(ctx, &Spec{
		Image: st.Image, Argv: []string{"env"},
		Env:  map[string]string{"ZERQON_SEALED": "yes"},
		User: "65534:65534", Timeout: 60_000_000_000, Net: NetNone,
	})
	switch {
	case err != nil:
		checks = append(checks, Check{Name: "env_sealing", OK: false, Detail: err.Error()})
	case strings.Contains(string(res.Stdout), hostCanaryVar+"="+hostCanaryValue):
		checks = append(checks, Check{Name: "env_sealing", OK: false, Detail: "host environment leaked into the worker"})
	case !strings.Contains(string(res.Stdout), "ZERQON_SEALED=yes"):
		checks = append(checks, Check{Name: "env_sealing", OK: false, Detail: "sealed env did not arrive"})
	default:
		checks = append(checks, Check{Name: "env_sealing", OK: true})
	}

	// 3. Path confinement: the host's filesystem root is not visible.
	res, err = st.Backend.Exec(ctx, &Spec{
		Image: st.Image, Argv: []string{"ls", "/zerqon-host-root-probe"},
		Env:  map[string]string{},
		User: "65534:65534", Timeout: 60_000_000_000, Net: NetNone,
	})
	switch {
	case err != nil:
		checks = append(checks, Check{Name: "path_confinement", OK: false, Detail: err.Error()})
	case res.ExitCode != 0:
		checks = append(checks, Check{Name: "path_confinement", OK: true, Detail: "host root not mounted"})
	default:
		checks = append(checks, Check{Name: "path_confinement", OK: false, Detail: "worker can see host paths"})
	}

	return checks, nil
}

// Passed reports whether every check succeeded.
func Passed(checks []Check) (bool, string) {
	for _, c := range checks {
		if !c.OK {
			return false, fmt.Sprintf("isolation self-test failed at %q: %s", c.Name, c.Detail)
		}
	}
	return true, ""
}

func nonZero(s string) bool { return s != "" && s != "0" }
