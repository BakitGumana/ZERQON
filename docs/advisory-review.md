# Reviewing a published vulnerability advisory

When a CVE or GHSA lands against something ZERQON ships - a Go dependency,
an npm package in the console, a pinned tool in the worker image, or the
base images - work it in this order. The goal is a recorded decision, not a
reflex upgrade: an advisory that does not apply is documented as not
applying, and one that does is fixed with a release note.

## 1. Triage (same day)

- Read the advisory: affected ranges, attack vector, preconditions.
- Map it to what actually ships:
  - Go dependencies: `go list -m all` and the `govulncheck` run in CI
    (`./scripts/verify.sh --security`). govulncheck reports only symbols
    the code actually reaches - an unreachable vuln is still documented,
    as unreachable.
  - Console: `npm --prefix web audit` against the lockfile.
  - Worker image: the pinned ARGs at the top of
    `containers/worker/Dockerfile` (nuclei, subfinder, sqlmap, ...) and the
    alpine base; a vulnerable *scanner tool* inside the sandbox is a lower
    severity class than one in the panel, but it is still recorded.
  - Sidecar images: `containers/egress` and the runner - these hold no
    target data but are on the task network.

## 2. Decide and record

For each affected component, record one of:

- **Not affected** - version out of range, or the vulnerable symbol is
  never called. Note the reasoning in the release notes entry.
- **Affected, no fix available** - state exposure, mitigation (config,
  posture, network position) and the tracking issue.
- **Affected, fix available** - bump, rebuild, release.

The finding goes into `CHANGELOG.md` under the release that carries the
fix (or the assessment, when the answer is "not affected").

## 3. Fix and release

1. Bump the dependency or image (keep pins explicit - no floating tags).
2. `go build ./... && go test ./...` (and `npm --prefix web ci && npm run
   build` for console changes).
3. Release per `docs/releasing.md`: tag push builds the archives, SHA-256
   sums, the CycloneDX SBOM (which should stop listing the vulnerable
   version - verify) and provenance attestations.
4. If the advisory is exploitable in a default deployment, cut the release
   as a patch and say so in the notes; do not sit on it for the next
   feature release.

## 4. Report a vulnerability in ZERQON itself

Through GitHub Security Advisories (private), not the public issue tracker.
See [SECURITY.md](../SECURITY.md).
