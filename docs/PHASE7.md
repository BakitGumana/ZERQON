# Phase 7 — v2 API + console surface

Phase 7 exposes the v2 engine to the operator: the API surface over the dual
graph, traces, findings and traffic, and the console screen that reads it.

## What landed

| Deliverable | Location |
|---|---|
| `POST /api/v2/tasks` — queue an autonomous task | `internal/web/v2.go` |
| `GET /api/v2/tasks` — recent tasks | `internal/web/v2.go` |
| `GET /api/v2/tasks/{id}/overview` — the planner's read model + counts | `internal/web/v2.go` |
| `GET /api/v2/tasks/{id}/traces` — worker traces (shared, framed payloads) | `internal/web/v2.go` |
| `GET /api/v2/tasks/{id}/findings` — v2 findings with verdicts | `internal/web/v2.go` |
| `GET /api/v2/tasks/{id}/traffic` — captured traffic index | `internal/web/v2.go` |
| `GET /api/v2/tasks/{id}/events?after=` — task events with a cursor | `internal/web/v2.go` |
| `Autonomous` console screen (Tasks ▸ Autonomous): queue, overview counts, live traces/findings/traffic | `web/src/screens/autonomous.tsx` |
| `graph.Store.ListTasks`, `storage.SQL()/IsPostgres()`, JSON tags on the v2 read models | support |

The screen polls every 2s; the engine itself remains event-driven
server-side. Without PostgreSQL the v2 endpoints answer 503 with an explicit
message (the engine schema is Postgres-only by the locked Phase 0 decision);
tests inject the memory stores and run the whole API contract hermetically.

## Verification

```sh
go test ./internal/web -run TestV2
npm run build   # in web/
```

The API test drives the full loop: queue a task → simulate engine activity
(status, goal, fact, trace, traffic, verified finding) → read it all back
with correct counts, verdicts and the events cursor.

## Deliberately deferred

WebSocket/SSE fan-out for v2 task events (the v1 scan stream already uses a
WebSocket; the v2 console polls task_events), the force-directed coverage
graph, approvals queue UI, chat screen, i18n/theme/prefs.
