# Phase 4 — Sandbox + egress

Phase 4 implements the execution boundary (invariant 8): agent commands run
only inside disposable, non-root, capability-dropped containers, and their
network egress passes an allowlist proxy with DNS pinning.

## What landed

| Deliverable | Location |
|---|---|
| Backend contract + spec validation (argv caps, timeout ceiling, sealed env keys) | `internal/sandbox/sandbox.go` |
| Docker backend (`docker run --rm`, cap-drop ALL, no-new-privileges, read-only rootfs, pids-limit) | `internal/sandbox/docker.go` |
| Kubernetes backend (ephemeral non-root Pod, sealed env, resource limits) | `internal/sandbox/kube.go` |
| `off` escape hatch — refuses without `ZERQON_SANDBOX=off`, warns on every call | `internal/sandbox/off.go` |
| Isolation self-test: privilege drop, env sealing, path confinement | `internal/sandbox/selftest.go` |
| Policy adapter (pipeline step 5 = a real container run; command-shaped tools only) | `internal/sandbox/policy.go` |
| `zerqon-runner` service + HTTP client (`POST /v1/exec`, token auth) | `cmd/zerqon-runner`, `internal/sandbox/runner.go` |
| Egress proxy: allowlist + one-shot DNS pinning + violation audit | `internal/egress/proxy.go`, `cmd/zerqon-egress-proxy` |
| `zerqon sandbox selftest` (operator command, exits non-zero on failure) | `internal/cli/sandbox.go` |
| Parity test: invariant 8 | `TestCommandRunsOnlyInSandbox` |

## Invariant 8 in practice

1. The pipeline cannot even be constructed without a sandbox backend —
   `policy.New` returns `ErrSandboxRequired`.
2. `PolicyTools` is the engine's only tool executor; without a wired pipeline
   it refuses outright.
3. A worker's bash call reaches the counting sandbox exactly once, with the
   exact argv, and the model-facing trace carries the sandbox's output.
4. The isolation self-test runs at startup (`zerqon sandbox selftest`): a
   worker that ran as root, saw the panel's environment, or mounted host
   paths fails the task before it starts. The `off` backend cannot pass it.

The Docker self-test was verified live:

```
ok    daemon            true
ok    privilege_drop    uid 65534
ok    env_sealing       true
ok    path_confinement  host root not mounted
```

## Egress model

The worker container gets `HTTP(S)_PROXY=<egress-proxy>` and nothing else;
the proxy enforces the per-task allowlist (hosts or `*.suffix`, dot-bounded),
resolves each host once, and dials only the resolved addresses — a rebinding
DNS answer cannot move the connection (the pinned set is sticky, and a
connection landing outside it is cut and recorded as a violation).

## Verification

```sh
go test -race ./internal/sandbox ./internal/egress ./internal/orchestrator
go test -tags docker ./internal/sandbox -run TestDockerIsolationSelfTest   # needs Docker + alpine:3.20
```

## Deliberately deferred

Kubernetes integration test against a live cluster (the backend is CLI-driven
and unit-shaped the same as docker), SOCKS5/UDP egress transports (P2
transport family), SELinux/AppArmor overlays and the Windows Desktop
named-volume caveat (P8 hardening docs).
