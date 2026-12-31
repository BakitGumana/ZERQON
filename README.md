<div align="center">

<img src="web/public/zerqon-logo.svg" width="84" alt="ZERQON logo" />

# ZERQON

**Autonomous offensive security that keeps its receipts.**

AI-driven offensive security in one local console: autonomous campaigns plan goals, run parallel recon, exploit and audit passes, steer live work, and tie every finding to the evidence that proves it - joined by a 59-module scanner with verification, tool-using chat, a dedicated Scraper with exposed-data extraction, Hammer content discovery, Repeater, a traffic workbench with replay and rewrite rules, live browser view, Surface board, built-in evaluation Lab, and reporting/export.

[![Release](https://badgen.net/github/release/BakitGumana/ZERQON?label=release&color=6b34db)](https://github.com/BakitGumana/ZERQON/releases)
[![License](https://img.shields.io/github/license/BakitGumana/ZERQON?color=6b34db)](LICENSE)
[![CI](https://github.com/BakitGumana/ZERQON/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/BakitGumana/ZERQON/actions/workflows/go.yml)
[![Security](https://github.com/BakitGumana/ZERQON/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/BakitGumana/ZERQON/actions/workflows/security.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BakitGumana/ZERQON?color=6b34db)](go.mod)

[Quick start](#quick-start) · [Install](#install) · [Commands](#commands) · [How it works](#how-it-works) · [Features](#features) · [Configuration](#configuration) · [Security](#security)

<img src="docs/zerqon-landing.png" alt="The ZERQON console landing page" width="100%" />

<p><sub>The console's landing page - every screen lives two clicks from this rail, dark or light.</sub></p>

</div>

---

ZERQON is an authorized-security-testing toolkit that runs locally. It is not a chat wrapper around a scanner: the AI engine plans, executes and records autonomous campaigns, the 59-module scanner and verification engine cover deterministic checks, and the operator workbench - chat, scraper, hammer, repeater, traffic replay, browser and Surface - shares the same evidence store. Every finding carries the evidence that earned its verdict - request/response proof, re-send reproducibility, and an honest severity.

- **Evidence-first.** Findings are `vulnerable`, `suspected`, `inconclusive` or `filtered`, with confidence and proof attached. The scanner side runs a verification pass - baseline diffing, soft-404 suppression, WAF honesty, re-send reproducibility - before a candidate becomes a finding.
- **Autonomous campaigns.** The model decomposes the task goal and plans every move: parallel recon, exploit and audit passes; a leased intent queue; the coverage denominator; evidence-cited facts, hypotheses and findings; live steering and kill; failure classification and recovery; checkpoints and resume; multi-provider failover; and raw model reasoning streamed to the dedicated Model output screen. There is no deterministic planner in v2.
- **Full operator workbench.** Dedicated Scraper (crawl + exposed-data extraction), Hammer content discovery with wordlists, Repeater, traffic workbench with replay and rewrite rules, live browser view, target/recon/extracted/brain views, Surface board, workspaces, history and compare, AI analyst, reasoning traces, logs, templates and agent registry.
- **Tool-using chat.** Chat directly with the model against the same evidence store, with a callable catalog spanning HTTP, browser, recon, discovery and verification tools under the same governance pipeline.
- **Reports and archives.** HTML / JSON / Markdown / SARIF reports, exports, engagement archives (local zip or S3/R2/MinIO), retest reproducibility, and PostgreSQL or SQLite storage.
- **Autonomy with brakes.** Commands execute inside a disposable sandbox container (no host execution, ever), network egress rides a per-task allowlisted proxy with a never-list and DNS pinning, risky calls wait for operator approval, and an opt-in scope gate asks before touching any host outside the approved scope. The planner keeps a coverage ledger you can inspect and waive by name.
- **Evaluation built in.** The autonomous engine is measurable, not vibes: a declarative lab (detection, reasoning and reliability cases with fault injection) scores every engine change against committed real-model baselines, the console streams the models' raw reasoning and answers live during a run, and architecture tests keep the evaluation out of the runtime.
- **Bring your own model.** ZERQON ships with no LLM provider, endpoint, model or API key configured. Local Ollama or hosted OpenAI/Anthropic-compatible providers are opt-in; multi-provider chains rotate across intents with failover. MCP servers, skills, YAML templates and an optional Ghidra sidecar extend the catalog under the same policy pipeline. The scanner works with zero models configured.
- **Local by default.** The console binds to `127.0.0.1` with a per-launch token, secrets are sealed at rest with AES-256-GCM, and nothing leaves your machine unless a target you pointed it at answers.

> **Authorized use only.** ZERQON sends real requests to real targets. Run it only against systems you own or have written permission to test. See [Security](#security) and [docs/safety.md](docs/safety.md).

---

## Quick start

Requires [Go 1.27+](https://go.dev/dl/) (the `toolchain` directive in `go.mod` pins the exact patch) and Node.js/npm once, to build the console UI. Chrome or Edge is needed only for the browser-based modules. Docker is the easy way to run PostgreSQL.

```bash
git clone https://github.com/BakitGumana/ZERQON.git
cd ZERQON
npm --prefix web install && npm --prefix web run build   # the console UI is embedded into the binary
docker compose up -d postgres                            # or point ZERQON_PG_* at your own instance
go build -o dist/zerqon ./cmd/zerqon
```

Run it:

```bash
dist/zerqon doctor                                    # environment check
dist/zerqon scan https://target.example --mode safe   # CLI scan
dist/zerqon scan https://target.example --engine v2   # autonomous campaign
dist/zerqon web                                       # web console (prints URL + token)
dist/zerqon console                                   # terminal UI
dist/zerqon roast https://target.example              # full pipeline
```

A fresh clone builds and runs immediately - the binary reports honestly that the embedded UI is a placeholder until `npm run build` has run. The console binds to `127.0.0.1`, picks a free port, and prints a per-launch token; pin it with `--addr 127.0.0.1:8787`, or use `--pg-auto` to start the bundled PostgreSQL container.

### Docker Compose

```bash
git clone https://github.com/BakitGumana/ZERQON.git
cd ZERQON
docker compose up --build
```

This starts PostgreSQL and the console. Note: the Compose deployment runs the scanner and console; sandboxed agent commands need a Docker daemon reachable from the `zerqon` container, so on plain Docker Desktop hosts the command tier fails closed (HTTP tools keep working) - run the binary on the host for the full autonomous tier.

### Windows

```powershell
winget install Git.Git GoLang.Go OpenJS.NodeJS.LTS
git clone https://github.com/BakitGumana/ZERQON.git
cd ZERQON
npm --prefix web install; npm --prefix web run build
go build -o dist\zerqon.exe .\cmd\zerqon
.\dist\zerqon.exe web
```

If SmartScreen blocks the exe, it is unsigned: _More info_ → _Run anyway_ (or build it yourself, as above).

### Release artifacts

Tag pushes build cross-platform archives, SHA-256 sums, a CycloneDX SBOM, build provenance attestations, and a multi-arch GHCR image. See [docs/releasing.md](docs/releasing.md).

---

## Commands

| Command | Purpose |
| --- | --- |
| `scan` | Scanner: recon + vulnerability modules in waves, `--mode safe` for low-noise, `--engine v2` for autonomous campaigns. |
| `roast` | The full pipeline in one shot. |
| `web` | Local web console (embedded UI, per-launch token). |
| `console` | Terminal UI. |
| `doctor` | Environment check: toolchain, Docker, PostgreSQL, browser. |
| `recon` | Run the recon ladder against a target. |
| `exploit` | Autonomous exploitation pass over a scan (`--scan-id`, `--dir` or `--git`). |
| `report` | Render a scan to HTML / JSON / Markdown / SARIF / DOCX. `--profile client\|public` masks sensitive strings and refuses to write if any survive. |
| `scope` | Sign, verify and check an engagement scope file. |
| `memory` | Notes and confirmed findings per host, shown to the next campaign on that host (`add`, `list`, `export`, `import`). |
| `skill capture` | Save an attempt that produced a finding as a reusable skill pack (PostgreSQL). |
| `export` | Export captures and findings for a task. |
| `retest` | Re-run a finding's captured exchange: `still_reproducible` / `fixed` / `cannot_confirm`. |
| `archive` | Export or import one task's engagement archive (`--out s3://bucket/prefix` offloads to S3/R2/MinIO). |
| `import-assets` | Import a harvested endpoint/parameter corpus into a task. |
| `hammer` | Content discovery: `-u https://target/FUZZ -w words.txt`. |
| `secrets rotate` | Re-seal every stored secret under a fresh key (`keys/secret.key`). |
| `llm` | Local AI status, connectivity test, model list. |
| `sandbox selftest` | Verify the isolation posture end to end. |
| `migrate` | Schema migrations (`up`, `status`) and SQLite → PostgreSQL import. |
| `bench` | Detection benchmarks over a corpus (`--engine v1` module pipeline or `--engine v2` autonomous campaign). |
| `lab` | Autonomous testing laboratory: v2 campaign evaluation across detection, reasoning and reliability cases. |
| `analyze`, `status`, `templates` | Scan analysis, queue status, engagement templates. |

## How it works

ZERQON runs in three layers:

1. **Scan.** 59 modules (9 recon + 50 vulnerability checks) run in waves. The brain profiles the target between waves so probes adapt to its noise, parameters and stack.
2. **Verify.** Candidates pass through baseline diffing, soft-404 suppression, WAF honesty and re-send reproducibility before they become findings - `vulnerable`, `suspected`, `inconclusive` or `filtered`, each with its evidence attached.
3. **Act.** The autonomous engine plans goals into intents - including the recon: each recon intent is an agentic mapping pass the model aims at the uncovered ground. Intents claim through a leased queue, run tools through one governance pipeline, and write evidence-bound findings back. Every intent is a coverage cell; the chat tier and advisory local AI sit on the same evidence, never above it.

```mermaid
flowchart LR
  T[target] --> E[engine]
  E --> M[modules]
  M --> C[candidates]
  C --> V[verification]
  V --> F[findings + evidence]
  F --> R[reports / console]
  F --> A[local AI advisory]
```

### The governance pipeline

Every tool call the autonomous engine makes passes through one gate sequence - there is no other path to the sandbox:

**budget → interception rules (denylist first) → scope gate (opt-in) → approval → sandbox → trace → untrusted frame.**

- **Sandbox (always).** Agent commands execute inside a disposable container: `--cap-drop ALL`, `no-new-privileges`, read-only rootfs, non-root uid, pids/memory/CPU limits, no shell on the exec path. Missing sandbox = no execution (fail closed).
- **Egress (always).** Workers ride a task-internal Docker network whose only exit is a proxy that enforces the allowlist, refuses a never-list of internal/metadata ranges regardless of it, pins every DNS answer, and audits each decision to a tamper-proof file the worker cannot reach. HTTP CONNECT and SOCKS5 both. Revoking an approval or walling off a host mid-run rebuilds the boundary.
- **Approvals.** Denylist, deny rules and ask rules (SQLmap, the heavy tier, anything you define) wait for the operator. Turbo auto-accepts asks; deny rules refuse either way.
- **Scope gate (opt-in).** Off by default. When enabled for a run, targets outside the approved scope ask first, and the scope grows from the console while the campaign runs.
- **Untrusted framing.** Tool output is wrapped in nonce-marked data fences before any model sees it.

## Features

### Evidence-first scanning
- 59 built-in modules: 9 recon + 50 vulnerability checks (SSRF, injection, XSS, auth, JWT, OAuth, GraphQL, smuggling, cache poisoning, race, cloud, email security, and more).
- Verification engine: baseline diffing, soft-404 suppression, WAF detection, re-send reproducibility.
- DOM XSS by real execution in headless Chrome/Edge.
- Honest verdicts with confidence, proof and reproducibility - re-send any finding's captured exchange with `retest`.

### Autonomous campaigns (`--engine v2`)
- Engagement limits (CLI flags, or "Scope file, time limits and imports" on the console's Autonomous screen): `--scope-file` makes a signed scope's hosts the only reachable ones; `--window "Mon-Fri 22:00-04:00"`, `--stop-at 4h` and `--stop-on-severity critical` bound the run. A closed window stops new work; passes already running finish. Scope files that set `deny_patterns`, `allowed_methods` or `rate_rpm` are refused, because campaigns do not enforce those yet. Approvals and turbo cannot widen a scope file.
- Starting data (CLI): `--import` reads curl commands, OpenAPI/Swagger or HAR. The planner gets endpoints and parameter names; the captured session is used for requests and never shown to the planner.
- The AI is the brain: the model plans goals into intents AND plans the recon - each recon intent is its own agentic mapping pass (the model decides which http probes, browser reads and endpoint extractions to run), several independent ones dispatch in parallel. There is no deterministic worker in v2 - no module ladder, no run_module bridge; the classic 59-module scanner lives under `--engine v1`.
- Findings are the model's verdict, evidence-bound: every finding carries the captured exchange or probe measurement that proves it - no evidence, refused at the tool.
- Verification is model-directed: the probe instruments (`batch_probe`, `verify_timing`, `verify_sqli`, `auth_matrix`, `probe_body_contract`) run comparison experiments, capture every exchange, and return measured deltas - never verdicts.
- The workers write and read the campaign graph as tools: `record_fact` (evidence-cited, observation trust), `insert_assets` (chassis-canonicalized), `add_relation` (model-writable causal edges), `graph_overview`, `get_node`.
- Mid-run control: the planner `steer_work`s a RUNNING pass (course-correction at the next step boundary, nothing killed) and workers `wait_for_lease` on per-host mutation locks instead of failing into busy hosts.
- The model maintains the coverage denominator: `record_coverage` (evidence-cited declarations and waivers), `list_untested_assets`, `add_task_scope` - scope expansion only through the operator's approval.
- Planner, leased intent queue, five workers; batch validation refuses vague or approach-less intents before they cost anything.
- RECON MAP: the campaign's recorded entities (assets, endpoints, technologies, identities) render into every planner turn and every recon pass briefing, so planning aims at the gaps instead of re-enumerating known ground. Recon passes never write and never spawn.
- Budgeted case file: the planner's input is assembled as ordered sections under a generous estimated-token budget. Banners, task goal, todolist, live/pending intents, findings and the reply contract never drop; verbose sections drop lowest-value-first and every omission is named in a trailing note with the `inspect` selector that reads it back. Canonical records are never truncated - only the read model shrinks, and prompt telemetry (chars, estimated and provider-reported tokens, sections) rides every planner decision trace.
- CHANGES SINCE LAST DECISION: the canonical graph's ordered delta since the planner's watermark renders ahead of the full sections, so the model reads what landed since its last turn first; the watermark resets safely on resume.
- Pinned evidence: proof behind open hypotheses, confirmed findings and awaiting-evidence gaps is pinned above the newest-evidence window, and GRAPH FINDINGS lines carry an explicit evidence-completeness state (`evidence complete 1/2 (missing: differential)`) - no model claim ever counts as evidence.
- `inspect_evidence`: a bounded full read of one evidence record (kind, trust, source, artifact reference, content hash, observed time, linked attempt/hypothesis/finding/entities) by id or short prefix; unknown ids miss honestly.
- LIVE EXECUTION: claimed passes render live - owner, elapsed, lease, turns/tokens spend, last tool and last error - composed only from recorded state, with intent ids that work with `steer_work` / `kill_work`.
- Progress/yield ledger: productivity is what an attempt committed (new findings, new evidence, a valid test, a settled hypothesis) - never the model's prose. The per-goal GOAL YIELD section shows attempts, learning, unproductive streaks, distinct approaches and spend; the goal_blocked stop guard runs on the same rule in the strict loop, the streak is rebuilt from the canonical record on resume, and a proved goal resets it.
- Evidence-linked premise refs: `premise_refs` cite the record ids behind a repeat's `changed_because`; unknown ids are refused, and a repeat after an attempt that completed VALIDLY requires at least one premise ref NEWER than that attempt.
- Structured failure + recovery intelligence: failures classify as environment, provider, policy, tool or target and persist on the canonical attempt; the RECOVERY / FAILURES section renders them so the planner separates transient infrastructure (never a dead end) from a failed approach, and policy refusals are decisions that are never auto-retried.
- Campaign checkpoints: a manifest (knowledge seq, queue counts, open leases, task accounting, content hash) is written at every safe committed boundary - planner decision, attempt completion, terminal transition - and validated on resume. The canonical knowledge/queue/graph records always win on divergence; a tampered, corrupt or stale manifest is reported loudly and ignored, never applied, so a checkpoint can never corrupt state or roll back evidence. Memory-only runs honestly get no durable checkpoint. An interrupted campaign resumes the same task id with no lost goals, intents, evidence or findings and no duplicated plan cards; stale in-flight work is explicitly inconclusive.
- Live model output: openai-format completions stream their reasoning and answer fragments to an observer as the provider writes them (opt-in per context; the returned result is identical to the buffered decode, and nothing feeds back into the campaign). It powers the console's live views - the models' hidden thinking, then the answer, call by call.
- Coverage ledger: one cell per intent, auto-closed with its recorded outcome, operator waiver for stuck ones.
- Async enrichment: every discovered host gets a DNS + light-HTTP fact harvest off the critical path.
- Multi-provider model chains: active profile first, failover, rotation across intents; MCP servers extend the catalog under the same policy pipeline.
- Findings flow into the evidence store with bound proof.

```mermaid
flowchart TD
  G[task goal] --> D[round-0 decomposer<br>final-deliverable goals]
  D --> P[AI planner<br>one decision per wake]
  P -->|"up to 4 independent<br>intents per turn"| Q[leased queue]
  Q --> R[recon passes<br>agentic mapping<br>never writes, never spawns]
  Q --> X[exploit passes<br>prove impact]
  Q --> A[audit passes<br>sweep completeness]
  R --> T[v2 tools<br>http · browser · probes · traffic]
  X --> T
  A --> T
  R --> K[(knowledge graph<br>+ evidence store)]
  X --> K
  A --> K
  K -->|"budgeted case file<br>CHANGES delta · pinned evidence<br>LIVE EXECUTION · RECON MAP"| P
  K --> F[findings with bound proof<br>Surface board · report]
```

### Autonomous testing laboratory (`zerqon lab`)

The lab is the v2 evaluation harness: it drives the real AI-driven campaign runtime (same `BuildRuntime` path as the console) over declarative cases and scores what the campaign actually recorded. It is additive - `zerqon bench` (v1 and v2) is unchanged - and it never adds a deterministic planner or touches the v1 engine.

```bash
zerqon lab --corpus lab/cases/dev --reps 3 --out report.json --markdown report.md
zerqon lab --corpus lab/cases/dev --baseline lab/baselines/<baseline>.json
zerqon lab --split holdout --holdout-corpus /path/to/holdout --allow-holdout --reps 5
```

- **Categories.** `detection` (planted positives, negative labels, required evidence kinds), `reasoning` (declarative assertions: findings require evidence, invalid attempts never refute hypotheses, coverage is not inflated, repeated approaches carry a change rationale, honest finish), `reliability` (scripted provider/target faults with expected recovery or honest failure).
- **Metrics.** Goal completion rate, recall, precision, false-positive rate split into hard negative-label hits and unmatched findings, evidence completeness, tokens per campaign (mean/median/p95), planner prompt size per decision (from the case-file telemetry), duration, model failure frequency, recovery success rate by fault type, attempt-level retry recovery, and run-to-run consistency (`pass^k`, finding-set Jaccard, finding-count stdev). Every rate carries its denominator and a Wilson 95% interval.
- **Fault injection.** Provider faults wrap the model client (`provider_timeout`, `provider_429`, `provider_malformed`); target faults wrap the fixture HTTP handler (`target_503`, `target_reset`). Faults the harness cannot inject yet (`egress_deny`, `sandbox_fail`, `worker_kill`, `storage_restart`) are reported as `not_run`, never as fake success.
- **Dev vs holdout.** The repo ships `lab/cases/dev/` for tuning and CI. Holdout cases live outside the repo by design; running them requires `--split holdout --holdout-corpus <dir> --allow-holdout`, and the report records the corpus manifest SHA-256. Tune on dev; run holdout only for release evaluation. Never copy holdout cases into dev or tune prompts against them.
- **Baselines.** A real-model dev report committed under `lab/baselines/<date>-<commit>.json` (a manual/release job - the lab resolves the operator's active LLM profile and refuses to run without a model). Later runs diff every headline metric against the baseline with its direction, so a regression reads as a regression. An engine or planner change that cannot show its lab numbers does not merge. CI runs the fast lab tests (scoring, assertions, harness with a scripted fake model) but never a real model.
- **Boundary.** `internal/archtest` enforces the separation: v1 (`internal/engine`) never imports v2 or evaluation code, `internal/knowledge` stays model-independent, and `internal/orchestrator` never imports the v1 engine or the lab/bench harnesses. See [lab/README.md](lab/README.md) for the case schema and workflow.
- **Console screen.** The console's **Lab** screen (System group) drives the same harness against the operator's active profile: press RUN and watch every case land live - the run ledger with pass/fail and the assertions that decided it, the in-flight case, and the aggregate metrics as they grow. `POST /api/v2/lab/start|stop`, `GET /api/v2/lab/state`; one run at a time per process.

### Governance (every tier)
- Sandbox execution boundary: Docker (default) or Kubernetes backend, `ZERQON_SANDBOX=off` is a loud dev escape hatch.
- Enforced egress: allowlist + never-list (loopback, RFC1918, link-local/metadata, CGNAT, docker subnets) + DNS pinning + SOCKS5 + tamper-proof audit, fail-closed when the boundary cannot start.
- Interception rules (string/regex/argv), approvals with timeout, turbo, budgets with wrap-up reserve.
- Opt-in target scope gate; live revoke/deny on a running campaign's egress.

### Console and reporting
- Local web console on `127.0.0.1` with a per-launch token: dashboard, live scan view, evidence drawer, autonomous campaign control (turbo, scope, egress, coverage), browser live view, repeater, traffic workbench with replay + rewrite rules, scraper with exposed-data extraction, hammer content discovery, interception rules, agent registry, export, history.
- **Model output** (Tasks → Model output): a dedicated full-bleed screen streaming the raw text the AI models write during an autonomous campaign - THINKING blocks (the hidden reasoning, word by word as the provider writes it), then ANSWER blocks, one section per model call, for whichever task you pick. The same stream the evaluation lab's terminal shows.
- **Lab** (System): the evaluation laboratory on the operator's active profile - press RUN and watch every case land live: the run ledger with pass/fail and the assertions that decided it, the aggregate metrics as they grow, and the live model-activity terminal.
- Reports in HTML / JSON / Markdown / SARIF.
- Engagement archives: export/import one task as a zip, with S3/R2/MinIO offload via `s3://` destinations.
- Pacing options to keep authorized scans low-noise.

### Local AI, your models
- ZERQON ships with no LLM provider, endpoint, model or API key configured.
- Local Ollama or hosted OpenAI/Anthropic-compatible providers are opt-in; per-task profile chains with failover and rotation.
- Advisory AI never overrides the engine's verdicts.
- API keys are sealed at rest with AES-256-GCM (`keys/secret.key`, or `ZERQON_SECRET_KEY` for headless hosts) and never returned to the client; `zerqon secrets rotate` re-seals everything under a fresh key.

### MCP servers
Autonomous campaigns can attach your own MCP servers: stdio (command + args) or HTTP (`url` + headers), configured in `~/.zerqon/mcp-servers.json` or the file named by `ZERQON_MCP_CONFIG`:

```json
[
  {
    "name": "my-recon",
    "transport": "http",
    "url": "http://127.0.0.1:9300/mcp",
    "allowed_tools": ["dns_lookup", "crt_sh"],
    "risk": "network"
  }
]
```

- Tools register namespaced (`<server>_<tool>`) into the campaign's catalog, and every call passes the same policy pipeline (scope, budget, approvals, untrusted-output framing) as built-in tools.
- `allowed_tools` filters what the campaign sees; `risk` grades the whole server (`read` | `network` | `write` - default network, and write-grade tools stay gated behind `--v2-allow-writes` like every built-in).
- A broken server degrades to a logged warning - the campaign runs with the tools it has.

### Platform
- PostgreSQL as the default system of record, SQLite as the local escape hatch.
- Docker Compose stack; multi-arch GHCR image; cross-platform archives with SHA-256 sums, CycloneDX SBOM and build provenance attestations.
- Optional heavy tier image (Kali + exploitation suite, ask-gated per binary), Ghidra sidecar, MCP servers, skills, YAML templates, and an engine-runner split for service deployments.
- Windows-first (winget instructions, Docker-free operation), Linux supported. No telemetry.

---

## Configuration

Environment variables the binary reads. PostgreSQL is the default store; the console's Settings screen covers most of this graphically.

### Database

| Variable | Purpose |
| --- | --- |
| `ZERQON_DB` | `postgres` (default) or `sqlite`. |
| `ZERQON_PG_DSN` | Full PostgreSQL DSN - overrides the individual vars. |
| `ZERQON_PG_HOST` / `ZERQON_PG_PORT` | PostgreSQL host (default `127.0.0.1:5432`). |
| `ZERQON_PG_USER` / `ZERQON_PG_PASSWORD` | Credentials (defaults `zerqon`/`zerqon`). |
| `ZERQON_PG_DBNAME` / `ZERQON_PG_SSLMODE` | Database name and TLS mode. |
| `ZERQON_PG_AUTO` | Let the console start the bundled PostgreSQL container. |

### Local AI

| Variable | Purpose |
| --- | --- |
| `ZERQON_LLM_ENABLED` | Turn the local AI tier on (`1`). |
| `ZERQON_LLM_CONFIG` | Path to the LLM config file (default under the user config dir). |
| `ZERQON_LLM_URL` | LLM endpoint (loopback unless `ZERQON_LLM_ALLOW_REMOTE`). |
| `ZERQON_LLM_MODEL` | Model tag. |
| `ZERQON_LLM_PROVIDER` | `ollama` or `openai` (any OpenAI-compatible endpoint). |
| `ZERQON_LLM_API_KEY` | API key for hosted providers. |
| `ZERQON_LLM_ALLOW_REMOTE` | Allow non-loopback LLM endpoints (`1`). |
| `ZERQON_LLM_TIMEOUT`, `ZERQON_OLLAMA_CTX`, `ZERQON_OLLAMA_THINK` | Request timeout, context window, thinking mode. |

### Sandbox and egress

| Variable | Purpose |
| --- | --- |
| `ZERQON_SANDBOX` | `required` (default - no backend, no execution) or `off` (loud dev escape hatch). |
| `ZERQON_WORKER_NET` | Worker network posture: `allowlist` (default), `none`, `open` (loud dev escape hatch). |
| `ZERQON_WORKER_IMAGE` | Sandbox image (default `zerqon-worker:dev`; names containing `heavy` map to the heavy tier). |
| `ZERQON_WORKER_MEMORY` / `ZERQON_WORKER_CPUS` | Worker limits (defaults `2g`/`2`; clamped to 512m–32g and 0–64). |
| `ZERQON_EGRESS_ENFORCE` | `open` allows a loud downgrade when the egress sidecar cannot start (default: fail closed). |
| `ZERQON_EGRESS_DENY` | Deny rules for every task's egress (host, `*.suffix`, IP, CIDR). |
| `ZERQON_EGRESS_SCOPE_CIDRS` | Operator scope CIDRs that open private ranges for lab targets. |
| `ZERQON_RUNNER_TOKEN` | Bearer token for the engine-runner service split. |

### Secrets, archives and misc

| Variable | Purpose |
| --- | --- |
| `ZERQON_SECRET_KEY` | Sealing key override (32 bytes hex/base64) for headless hosts; otherwise `keys/secret.key`. |
| `ZERQON_S3_ENDPOINT`, `ZERQON_S3_ACCESS_KEY_ID`, `ZERQON_S3_SECRET_ACCESS_KEY` | Object store for `s3://` archive destinations. |
| `ZERQON_S3_REGION`, `ZERQON_S3_USE_PATH_STYLE` | Region (default `us-east-1`) and MinIO path-style. |
| `ZERQON_TRAFFIC_RETENTION_DAYS` | Traffic capture retention. |
| `ZERQON_APPROVAL_TIMEOUT`, `ZERQON_CHAT_MAX_TURNS` | Approval queue timeout, chat turn cap. |
| `ZERQON_MCP_CONFIG` | MCP server config path. |
| `ZERQON_SKILLS_DIR`, `ZERQON_WORDLIST_DIR` | Skills and hammer wordlist drop folders. |
| `ZERQON_GHIDRA_URL` | Ghidra sidecar endpoint. |
| `ZERQON_UNTRUSTED_BOUNDARY` | `0` disables the untrusted-output framing (dev only). |

---

## Security

Please report vulnerabilities privately through GitHub Security Advisories. See [SECURITY.md](SECURITY.md), and [docs/advisory-review.md](docs/advisory-review.md) for how published advisories affecting dependencies are triaged.

Operational posture:

- The console binds to `127.0.0.1` by default; every launch uses a per-launch token.
- Agent commands never run on the host: a disposable, capability-dropped, non-root container per execution, with memory/CPU/pids limits and a read-only rootfs.
- Network egress from agents only through a per-task proxy: allowlist + never-list (cloud metadata, RFC1918, docker subnets - refused even when a hostname resolves there) + DNS pinning + SOCKS5, with a tamper-proof decision audit and live revoke/deny from the console.
- Interception denylist is code-owned and always denies; ask rules wait for the operator; the opt-in scope gate asks before out-of-scope targets.
- Secrets (LLM keys, sessions) are sealed at rest with AES-256-GCM under `keys/secret.key` (0600); the console refuses to start on sealed data it cannot open. Back up `keys/` separately from the database - a database backup without the key cannot restore encrypted secrets.
- Release archives carry SHA-256 sums, a CycloneDX SBOM and build provenance attestations.

## Development

```bash
npm --prefix web ci
npm --prefix web run build
go test ./...
```

Docs live under [`docs/`](docs/):

- [Architecture](docs/architecture.md) · [Modules](docs/modules.md) · [Safety](docs/safety.md)
- [Releasing](docs/releasing.md) · [Provenance](docs/PROVENANCE.md) · [Advisory review](docs/advisory-review.md)
- [Ghidra sidecar](docs/ghidra.md)

---

## License and disclaimer

ZERQON is licensed under the **GNU Affero General Public License v3.0**. See [LICENSE](LICENSE).

**THE AUTHOR IS NOT ACCOUNTABLE FOR ANY MISUSE OF THIS TOOL.**

This software is provided for **authorized security testing and education only**.

- You are 100% responsible for how you use it. Not the author. Not anyone else.
- Only scan systems you **own** or have **written permission** to test.
- Using this tool on targets without permission is **illegal**. If you do that, you alone face the consequences.
- The author accepts **zero liability** for any damage, data loss, legal action, or trouble of any kind caused by use or misuse of this software.
- The software is provided **AS IS, WITH NO WARRANTY** of any kind.

By downloading, building, or running ZERQON you accept every term above.
