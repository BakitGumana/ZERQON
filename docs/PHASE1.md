# Phase 1 — Orchestration mechanics + dual graph

Phase 1 implements the v2 engine's skeleton: the dual graph (exploration +
shared assets), the durable intent queue with leases, and the event-driven
planner/worker loops. The invariants from the locked plan are enforced by the
parity tests in `internal/orchestrator/parity_test.go`.

## What landed

| Deliverable | Location |
|---|---|
| Dual graph service (exploration + assets) | `internal/graph` |
| Asset canonicalization: kind/parent/dedup computed by the program | `internal/graph/asset.go` |
| In-memory graph store (tests / offline engine) | `internal/graph/memory.go` |
| PostgreSQL graph store (engine schema) | `internal/graph/postgres.go` |
| Intent queue: memory + PostgreSQL (`FOR UPDATE SKIP LOCKED` leases) | `internal/orchestrator/queue.go`, `queue_pg.go` |
| Event-driven engine: one planner loop + N worker loops | `internal/orchestrator/engine.go` |
| Wake bus (every graph write wakes the planner, coalesced) | `graph.Service.SetWake` |
| Hypothesis ledger + worker traces (shared, searchable) | `core/task_engine.go`, graph stores |
| Lifecycle: run / pause / resume / drain / stop / deadline | `internal/orchestrator/engine.go` |
| Discovery gate (no duplicate objectives) + stagnation detection | `internal/orchestrator/engine.go` |
| Engine tables for traces + hypotheses | `db/migrations/0002_traces_hypotheses.sql` |
| Parity tests (invariants 1–4, 10) | `internal/orchestrator/parity_test.go` |

## The four enforced invariants

1. **Planner is the sole intent source** — `DecisionAddIntent` only exists on
   the planner's `Decision`; workers receive a `WorkContext` with no way to
   enqueue. `TestPlannerIsSoleIntentSource`.
2. **A worker claims exactly one intent, executes, writes back, stops** —
   `TestWorkerClaimsOneIntentAndStops`.
3. **Every graph write wakes the planner** — `graph.Service` notifies on every
   write; the engine coalesces wakes into one pending signal (event-driven, no
   polling). `TestGraphWriteWakesPlanner`, `TestEngineIsEventDriven`.
4. **Agents submit raw observations; the program computes assets** —
   `ComputeAsset` derives kind, canonical key, parent chain and dedup key.
   `TestAssetParentAndDedupComputedByProgram`.

## Asset canonicalization

A worker submits a raw string (`https://api.example.com:8443/v1/users`). The
program derives the chain `endpoint → app → service → subdomain → root domain`,
each with a `company|kind|key` dedup key, and inserts ancestors first so no
orphan children exist. `graph.Observe` is the only write path; duplicates
dedupe to the same asset id.

## Lifecycle

| Operation | Behavior |
|---|---|
| `Run` | Creates/persists the task, starts one planner + N workers, blocks until terminal |
| `Pause` / `Resume` | Workers park after the current intent; no polling (wake-based) |
| `Drain` | Planner stops creating intents; queued work finishes; task closes `operator_stopped` |
| `Stop` | Killswitch; the in-flight intent returns to `pending` (reclaimable) |
| Deadline | `TaskDeadline` expires → `failed/timeout` (terminal-reason taxonomy) |
| Lease | Intent claims expire; `RequeueExpired` requeues with spent budget preserved (`Progress`) |

## Testing

```sh
# unit + parity (in-memory stores)
go test -race ./internal/orchestrator ./internal/graph

# Postgres integration (needs a database, e.g. docker compose up -d postgres)
ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
  go test -tags postgres ./internal/graph ./internal/orchestrator
```

## Deliberately not in Phase 1

- LLM-backed planner/worker roles (`internal/agent/roles`) — Phase 3 wires the
  provider pool; the `Planner`/`Worker` interfaces here are the seams.
- Tool execution through the policy/sandbox pipeline — Phase 3/4; `ToolRunner`
  is nil in this phase and tools fail closed (`tool_denied` trace).
- v2 HTTP API + console screens — Phase 7.
- The engine is not yet reachable from the CLI: `--engine=v2` still warns and
  falls back to v1 (`orchestrator.Available()` stays false) until the planner
  role exists in Phase 3.
