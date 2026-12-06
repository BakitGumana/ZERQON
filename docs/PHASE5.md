# Phase 5 — Tool ecosystem

Phase 5 turns the pipeline into a working tool set (plan section "Tool
ecosystem"): a registry the planner/worker can discover, with each tool
declaring HOW it runs and WHAT it may touch. Every execution still passes
the single policy pipeline — the registry only adds the execution shape.

## What landed

| Deliverable | Location |
|---|---|
| Tool registry: declared risk, JSON schemas, discovery catalog | `internal/tools/registry.go` |
| Execution shapes: in-process (http/files/...) vs container (bash) — both pipeline-gated | `policy.Call.InProcess`, `policy.Options.InProcess` |
| `http` tool: scoped request, wire-format capture, returns `traffic_id` (invariant 5's proof pointer) | `internal/tools/http.go` |
| `webfetch` tool: GET + tag/script/style-stripped readable text | `internal/tools/misc.go` |
| `files` tool: read/write/list confined to the task dir (escape-proof) | `internal/tools/misc.go` |
| `ask_operator` tool: human-in-the-loop through the approval channel | `internal/tools/misc.go` |
| `bash` tool: declared command-shaped, refuses in-process execution | `internal/tools/misc.go` |

## Two execution shapes, one gate

```
worker ActionTool
  └─ PolicyTools.Execute ──► Pipeline.Execute
        ├─ target gate → scope → budget → approval (rules)
        └─ execution boundary
             ├─ command-shaped ──► sandbox container (invariant 8)
             └─ InProcess ──────► registry executor (not process execution)
```

The `http` tool's capture is the bridge to Phase 2: its `traffic_id` feeds
`WriteFinding`, so a worker can prove what it saw with a verbatim quote from
the exact response it received.

## Verification

```sh
go test -race ./internal/tools ./internal/policy ./internal/orchestrator
```

The tests prove: capture round-trips to the traffic store, tags/styles are
stripped from fetched text, file paths cannot escape the task dir (including
`..\\` forms), the operator channel is deny-closed and attributable, and the
bash tool refuses in-process execution.

## Deliberately deferred

MCP client (`internal/mcp`), skills and knowledge bases, search integrations,
notify (P6 channels), tool RAG over embeddings + the capability ledger (the
registry's `Describe()` catalog is the foundation), custom user tools.
