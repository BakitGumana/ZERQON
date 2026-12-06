# Provenance and clean-room statement

ZERQON's v2 engine is inspired by the **mechanics** of
[reference project](https://github.com/example/reference-project): planner-only intent generation, a
leased intent queue, N workers, a dual graph, evidence-bound findings, a single
policy pipeline, budgets, a sandbox boundary and untrusted-output framing.

## What we copied

We copied **behaviour and contracts**, not source files:

- the ten invariants documented in `internal/orchestrator/parity_test.go`;
- the shape of the data model (tasks, intents, exploration graph, asset graph,
  coverage ledger, traces, evidence, traffic index, LLM ledger);
- the ordering of the tool policy pipeline (target gate → scope → budget →
  approval → sandbox → trace → untrusted frame);
- the orchestration mechanics implemented in Phase 1: planner-only intent
  generation, one-claim-per-worker leases with expiry, program-computed asset
  canonicalization (kind/parent/dedup), write-back-wakes-planner, and the
  pause/drain/stop/timeout lifecycle (`docs/PHASE1.md`).

## What we did not copy

No reference project source file has been vendored, translated line-for-line, or pasted
into this repository. Names, file layout and Go APIs are ZERQON's own and were
chosen to fit the existing scanner.

## Licensing

Both projects are AGPL-3.0. If a future change does vendor an reference project file, that
file must keep its original copyright header and the change must be recorded
here. Until then, this document is the clean-room record.

## Upstream

reference project — <https://github.com/example/reference-project> — AGPL-3.0.
ZERQON — <https://github.com/IloveSinigang666/zerqon> — AGPL-3.0.
