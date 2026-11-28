# Releasing

## Version bump

The CLI version lives in `internal/cli/root.go` (`var Version`, shown by
`zerqon --version`; default `2.0.0-dev`). It is overridden at build time
via ldflags. Update `CHANGELOG.md` in the same commit.

## Build

```bash
# web console UI must exist before building distributable binaries
cd web && npm install && npm run build && cd ..

go build -ldflags "-X github.com/IloveSinigang666/zerqon/internal/cli.Version=vX.Y.Z" \
         -o dist/zerqon ./cmd/zerqon
```

## Tag a release

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```

## CI

- `go.yml` — vet, test, build on every push/PR (multi-OS matrix).
- `security.yml` — weekly `govulncheck` scan.

There is no publish workflow: releases are source tags, users build
from source (see the README for per-platform build steps).
