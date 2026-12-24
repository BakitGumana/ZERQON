# Releasing

## Version bump

The CLI version lives in `internal/cli/root.go` (`var Version`, shown by
`zerqon --version`; default `2.0.0-dev`). It is overridden at build time
via ldflags. Update `CHANGELOG.md` in the same commit.

## Build

The console UI is embedded in the binary (`web/embed.go`, `//go:embed
all:dist`), so a distributable build MUST run the UI build first; the
committed `web/dist/.gitkeep` placeholder keeps a fresh clone compiling
with an honest "UI not built" message instead.

```bash
# the console UI becomes part of the binary (embed input)
npm --prefix web ci && npm --prefix web run build

go build -trimpath \
  -ldflags "-X github.com/IloveSinigang666/zerqon/internal/cli.Version=vX.Y.Z" \
  -o dist/zerqon ./cmd/zerqon
```

The binary then runs anywhere with no checkout: disk `web/dist` overrides
the embedded UI (development), the embedded copy is the fallback.

## Tag a release

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```

The tag push runs `.github/workflows/release.yml`, which publishes:

- **Archives** for windows/amd64, windows/arm64, linux/amd64, linux/arm64
  and darwin (amd64 + arm64), each a zip around a `-trimpath` binary with
  the version stamped via ldflags and the UI embedded.
- **SHA256SUMS** over every archive plus the SBOM.
- **CycloneDX SBOM** (`zerqon-sbom.cdx.json`) over the built artifacts.
- **Build provenance attestations** (`actions/attest-build-provenance`)
  for the archives, the checksums and the SBOM; verify with
  `gh attestation verify <artifact> -R IloveSinigang666/zerqon`.
- **GHCR image** (`ghcr.io/IloveSinigang666/zerqon`) for linux/amd64 and
  linux/arm64, tagged `{version}`, `{major}.{minor}` and (for non-prerelease
  tags) `latest`. The image carries the same embedded UI.

## Building from source

Releases are also reproducible by hand: the two commands under "Build"
are the whole recipe on any platform Go 1.27 supports. The Dockerfile
builds the same artifact (its web stage feeds the embed).

## CI

- `go.yml` - vet, test, build on every push/PR (multi-OS matrix).
- `security.yml` - weekly `govulncheck` scan.
- `release.yml` - the publish pipeline above (tag pushes only).
