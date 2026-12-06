# Phase 2 — Evidence & traffic

Phase 2 builds the proof pipeline (plan section 6): a recording MITM proxy,
the traffic store (index + blobs), replay, HAR export, and the evidence store
that enforces invariant 5 — a finding is `verified` only with a bound
request/response whose decoded body carries the verbatim quote.

## What landed

| Deliverable | Location |
|---|---|
| Per-install CA in `data/keys` (key `0600`), per-host leaf minting | `internal/traffic/ca.go` |
| Recording MITM proxy (`CONNECT` + absolute-form plain HTTP) | `internal/traffic/proxy.go` |
| Traffic store: memory + PostgreSQL (`engine.traffic_index`) + blob files | `internal/traffic/store.go`, `postgres.go` |
| Gzip/deflate decode before quote checks | `internal/traffic/record.go` |
| Replay (normal + insecure opt-in) | `internal/traffic/replay.go` |
| HAR 1.2 export | `internal/traffic/har.go` |
| Findings + evidence store (memory + PostgreSQL) | `internal/evidence` |
| Program-computed fingerprint + per-task dedup | `internal/evidence/evidence.go`, migration `0003` |
| Quote verification (invariant 5) + POE levels + verify status | `internal/evidence/verify.go` |
| Retest loop: `still_reproducible / fixed / cannot_confirm`, auto-close on fixed | `internal/evidence/verify.go` |
| Engine write-back `WriteFinding` → `FindingSink` (fail closed without a sink) | `internal/orchestrator/engine.go` |
| Parity test: invariant 5 | `TestFindingRequiresBoundEvidenceAndQuote` |

## Invariant 5 in practice

1. A worker's tool records its HTTP exchange and returns a `traffic_id`
   (mirrored into the worker's trace).
2. The worker reports a finding with `WriteFinding{TrafficID, Quote}`.
3. `evidence.Verifier` parses the bound response, **decodes gzip/deflate**,
   and checks the quote verbatim.
4. Match → evidence `verified`, finding verdict `verified`. No match →
   evidence `failed`, finding stays `suspected`. No binding → the candidate
   is not even recorded (fail closed).

Agents never set verdicts; the program does.

## Lifecycle of a retest

`Retest(findingID, check)` runs the probe and applies:

- reproduces → `still_reproducible` (stays open, retest evidence row added)
- clean → `fixed` (finding auto-closes; **original evidence preserved**)
- error → `cannot_confirm` (recorded only)

## Verification

```sh
go test -race ./internal/traffic ./internal/evidence ./internal/orchestrator

ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
  go test -tags postgres ./internal/traffic ./internal/evidence ./internal/graph ./internal/orchestrator
```

The MITM test runs a full loop: client → proxy (`CONNECT`, leaf minted from
the per-install CA) → TLS upstream, then asserts the captured record's
decoded body carries the secret.

## Deliberately deferred (rest of the P2 inventory)

HAR **import**, rewrite rules, tamper hooks, transparent proxy (Linux-only),
SOCKS5 + UDP, raw TCP/UDP capture, encrypted snapshots, cold archive, FTS
queue. The core store/replay/verify path above is the part every other phase
depends on; the transport variants layer onto it without interface changes.
