# Phase 3 — Policy pipeline + LLM pool

Phase 3 implements the safety core (plan section 5) and the model layer
(section 8). Three invariants land here: the single policy pipeline (6),
budget-gated model calls (7), and the untrusted boundary (9).

## What landed

| Deliverable | Location |
|---|---|
| The ONE pipeline: target gate → scope → budget → approval → sandbox → trace → untrusted frame | `internal/policy/pipeline.go` |
| Intercept rules: string / regex / argv-prefix with compound-argv safety | `internal/policy/intercept.go` |
| Always-allow-beating denylist + attributable approvals (deny-closed default) | `internal/policy/intercept.go`, `approvals.go` |
| Budget gate: task tokens/turns with a wrap-up reserve | `internal/policy/budget.go` |
| Untrusted boundary (nonce framing, `ZERQON_UNTRUSTED_BOUNDARY=0` disables) | `internal/policy/untrusted.go` |
| Engine tool path: `PolicyTools` adapts the pipeline to `ToolRunner` | `internal/orchestrator/policytool.go` |
| LLM pool: anthropic / openai / openai-responses / ollama wire formats, failover, A/B rotation, health probes | `internal/llmpool` |
| Token accounting ledger (memory + `engine.llm_usage`) | `internal/llmrec` |
| Parity tests: invariants 6, 7, 9 | `internal/orchestrator/parity_test.go`, `internal/policy/policy_test.go` |

## Invariant 6 — one pipeline, no bypass

The engine's only `ToolRunner` implementation for production is
`PolicyTools{Pipe}`. `Pipeline.Execute` runs every gate in order and traces
every outcome (run or declined, with the refusing rule or approver). The
parity test drives a worker whose tool calls are refused by the target gate
and the argv denylist and proves the sandbox executed zero times — then a
clean call gets through, framed and traced.

## Invariant 7 — budgets gate model calls

- Policy level: `BudgetGate.Allow(kind, estimate)` refuses worker spends that
  would cross the wrap-up reserve (`remaining - estimate < reserve`); the
  wrap-up role may spend into it. Turn budgets gate planner/worker calls.
- Engine level: every planner wake offers a call; the pre-call gate stops at
  the budget and the task closes `budget_exhausted` even while events keep
  arriving (`TestBudgetGatesLLMCall`).

## Invariant 9 — untrusted framing

Every sandbox output is wrapped between fresh nonce markers with a system
note (`UNTRUSTED DATA`). The parity test feeds a payload that tries to close
the frame and spoof a nonce; the frame's nonce is fresh, opens and closes
exactly once, and the raw bytes are preserved separately for the evidence
path. `ZERQON_UNTRUSTED_BOUNDARY=0` is the explicit operator escape hatch.

## argv-prefix rules (copied semantics)

A pattern is a JSON array of 1–8 tokens and matches only a single simple
command whose parsed argv starts with the pattern positionally. Flags after
the prefix are irrelevant by construction. Pipes, lists, redirections, prefix
assignments (`FOO=bar cmd`), subshells, background jobs, wrappers and
`$()`/backtick substitutions never match. The denylist is evaluated first and
always wins over allow rules.

## LLM pool

Profiles carry name/format/base-url/model/key/priority. `Complete` walks the
chain from the rotation offset and fails over on any error; `Rotate` spreads
equal-priority workers A/B; `Health` probes all profiles concurrently
(3s timeout). Wire formats implemented: Anthropic `/v1/messages`
(`x-api-key`), OpenAI `/v1/chat/completions` (covers compatible relays),
OpenAI `/v1/responses`, Ollama `/api/chat` (keyless, `stream:false`, eval
counts as usage).

## Deliberately deferred

Rules CRUD + pending-approval console queue (`engine.intercept_pending`
wiring, P6), risk-assessment closed judge, target dial/redirect guards, and
the runtime egress guard ride with the sandbox work (P4); Bedrock gateway
needs AWS signing and lands with provider parity tests against recorded
traffic (P8 hardening).

## Verification

```sh
go test -race ./internal/policy ./internal/llmpool ./internal/llmrec ./internal/orchestrator
ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
  go test -tags postgres ./internal/llmrec
```
