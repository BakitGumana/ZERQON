# Phase 8 — Hardening & release

Phase 8 is the release gate: CI that tests what the engine actually ships,
the security scanner, and the release checklist.

## What landed

| Deliverable | Location |
|---|---|
| CI: vet, `-race` unit tests on Linux+Windows, PostgreSQL integration tests against a real server (Linux), all three binaries, console build | `.github/workflows/go.yml` |
| `govulncheck` job | `.github/workflows/go.yml` |
| CI builds the RIGHT entrypoints (`cmd/zerqon`, runner, egress proxy — the old `cmd/rmw` name is gone) | `.github/workflows/go.yml` |
| Release checklist (manual gates before tagging) | this document |

## Release checklist

1. `go vet ./...` and `go test -race ./...` green on both OSes.
2. PostgreSQL integration suites green (`-tags postgres`) against a fresh
   server; `migrate up` idempotent on an existing database.
3. `zerqon sandbox selftest` passes on the release host (privilege drop,
   env sealing, path confinement). The `off` backend must FAIL the self-test.
4. `govulncheck ./...` — no reachable HIGH/CRITICAL findings.
5. Console: `npm run build` clean; sidebar acceptance (every destination
   ≤2 clicks, no emoji icons, keyboard-usable collapsed rail).
6. `docs/PROVENANCE.md` still accurate (clean-room statement).
7. Tag `vX.Y.Z`; the Docker image builds from the committed tree
   (`docker compose build`) with the embedded schema (no external files).

## Operational runbook pointers

- Backups: `pg_dump zerqon` (blobs live on disk under `data/traffic/_blobs`;
  back up both, and restore them together).
- Secrets: `keys/secret.key` (0600) and `data/keys/ca.key` (0600) are
  machine-local; losing `secret.key` makes sealed data unreadable by design.
- The runner and egress proxy are separate processes; bind them to
  127.0.0.1 unless the panel is remote.

## Deliberately deferred

Multi-arch GHCR images and installers (scripts exist as Dockerfile +
compose; registry publishing needs registry credentials), SBOM generation
(needs syft in CI), systemd unit examples, update-check banner.
