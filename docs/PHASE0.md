# Phase 0 — PostgreSQL foundation

Phase 0 moves ZERQON's system of record to PostgreSQL and introduces the v2
data model, migration framework, SQLite importer and engine flag. It is the
foundation every later phase builds on.

## What landed

| Deliverable | Location |
|---|---|
| Embedded numbered migrations | `db/migrations/*.sql`, `db/embed.go` |
| Migration runner (one transaction per file) | `internal/storage/migrate` |
| PostgreSQL opener + dialect shim | `internal/storage/postgres.go` |
| v1 tables translated to PostgreSQL | `db/migrations/0000_v1_core.sql` |
| v2 engine schema (`engine` namespace) | `db/migrations/0001_engine_init.sql` |
| SQLite → PostgreSQL importer | `internal/storage/importer` |
| `zerqon migrate up|status|import` | `internal/cli/migrate.go` |
| `--engine=v1|v2` (v2 is a safe no-op) | `internal/cli/root.go`, `internal/cli/engine.go` |
| v2 shared types | `internal/core/task.go` |
| Orchestrator package + 10 invariant tests | `internal/orchestrator` |
| Local stack | `docker-compose.yml`, `Dockerfile` |

## Configuration

PostgreSQL is the default (`ZERQON_DB=postgres`). Either provide a DSN:

```
ZERQON_PG_DSN=postgres://user:pass@host:5432/zerqon?sslmode=disable
```

or the individual variables:

| Variable | Default |
|---|---|
| `ZERQON_DB` | `postgres` (`sqlite` is the dev escape hatch) |
| `ZERQON_PG_HOST` | `127.0.0.1` |
| `ZERQON_PG_PORT` | `5432` |
| `ZERQON_PG_USER` | `zerqon` |
| `ZERQON_PG_PASSWORD` | `zerqon` |
| `ZERQON_PG_DBNAME` | `zerqon` |
| `ZERQON_PG_SSLMODE` | `disable` |
| `ZERQON_PG_MAX_OPEN` | `10` |
| `ZERQON_PG_MAX_IDLE` | `5` |

## Run locally

```sh
docker compose up -d postgres
go run ./cmd/zerqon migrate up
go run ./cmd/zerqon scan https://example.test
```

Open the console:

```sh
go run ./cmd/zerqon web --addr 127.0.0.1:8787
```

Build the full container stack:

```sh
docker compose up --build
```

## Migrate an existing SQLite database

The importer is additive and idempotent (`ON CONFLICT DO NOTHING`):

```sh
# default source: %APPDATA%\zerqon\zerqon.db on Windows
go run ./cmd/zerqon migrate import

# explicit source and DSN
go run ./cmd/zerqon migrate import --from ./zerqon.db --dsn "$ZERQON_PG_DSN"
```

It imports every known v1 table, intersects source/destination columns (so an
older SQLite file still works), and advances `BIGSERIAL` sequences afterwards.

## Engine flag

`--engine=v1` (default) runs the existing scanner. `--engine=v2` validates
the flag, prints a notice and runs v1; this is the Phase 0 safe no-op. The v2
planner/worker loops land in Phase 1.

## Verification

```sh
go build ./...
go test ./internal/storage/...
go test ./internal/orchestrator/...
go run ./cmd/zerqon migrate status --dsn "$ZERQON_PG_DSN"
```

The ten skipped tests in `internal/orchestrator/parity_test.go` are the
contract for the reference project mechanics; they turn green phase by phase.

## Deliberately not in Phase 0

- Planner/worker loops and the intent queue (Phase 1).
- MITM traffic proxy and evidence verification (Phase 2).
- Policy pipeline, approvals and LLM pool (Phase 3).
- Sandbox runner and egress proxy (Phase 4).

## Rollback

Set `ZERQON_DB=sqlite` to keep using the legacy file. PostgreSQL data is
untouched by the escape hatch, so switching back is one environment variable.
