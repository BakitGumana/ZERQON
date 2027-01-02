# How ZERQON works

The full detail behind the [README](../README.md): the layers, the safety pipeline, autonomous campaigns and the lab.

## The three layers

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
- Engagement limits (CLI flags, or "Scope file, time limits and imports" on the console's Autonomous screen): `--scope-file` makes a signed scope's hosts the only reachable ones; `--window "Mon-Fri 22:00-04:00"`, `--stop-at 4h` and `--stop-on-severity critical` bound the run. Only a proven finding triggers the severity stop. A closed window stops new work; passes already running finish. Scope files that set `deny_patterns`, `allowed_methods` or `rate_rpm` are refused, because campaigns do not enforce those yet. Approvals and turbo cannot widen a scope file.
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
- Restart: a pass interrupted by a stop or a crash continues from its saved conversation, with the steps and tokens it had left. A tool call that was running at that moment is marked as possibly sent, so the model checks before repeating a change. Queued work that never started is closed and goes back to the planner. The campaign's token spend and budget carry over as well; resuming one that had already used up its budget grants it one more allowance of the same size.
- Live model output: openai-format completions stream their reasoning and answer fragments to an observer as the provider writes them (opt-in per context; the returned result is identical to the buffered decode, and nothing feeds back into the campaign). It powers the console's live views - the models' hidden thinking, then the answer, call by call.
- Coverage ledger: one cell per intent, auto-closed with its recorded outcome, operator waiver for stuck ones.
- Async enrichment: every discovered host gets a DNS + light-HTTP fact harvest off the critical path.
- Multi-provider model chains: active profile first, failover, rotation across intents; a campaign waits out a temporary provider outage (rate limit, 5xx, timeout, lost connection) for up to 10 minutes before it fails, and fails at once on errors waiting cannot fix; MCP servers extend the catalog under the same policy pipeline.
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
- **Boundary.** `internal/archtest` enforces the separation: v1 (`internal/engine`) never imports v2 or evaluation code, `internal/knowledge` stays model-independent, and `internal/orchestrator` never imports the v1 engine or the lab/bench harnesses. See [lab/README.md](../lab/README.md) for the case schema and workflow.
- **Console screen.** The console's **Lab** screen (System group) drives the same harness against the operator's active profile: press RUN and watch every case land live - the run ledger with pass/fail and the assertions that decided it, the in-flight case, and the aggregate metrics as they grow. `POST /api/v2/lab/start|stop`, `GET /api/v2/lab/state`; one run at a time per process.

### Governance (every tier)
- Sandbox execution boundary: Docker (default) or Kubernetes backend, `ZERQON_SANDBOX=off` is a loud dev escape hatch.
- Enforced egress: allowlist + never-list (loopback, RFC1918, link-local/metadata, CGNAT, docker subnets) + DNS pinning + SOCKS5 + tamper-proof audit, fail-closed when the boundary cannot start.
- Interception rules (string/regex/argv), approvals with timeout, turbo, budgets with a wrap-up reserve: when the tokens run out, the planner gets up to four turns from it to prove goals and write the closing report, and can start no new work.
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

### Platform
- PostgreSQL as the default system of record, SQLite as the local escape hatch.
- Docker Compose stack; multi-arch GHCR image; cross-platform archives with SHA-256 sums, CycloneDX SBOM and build provenance attestations.
- Optional heavy tier image (Kali + exploitation suite, ask-gated per binary), Ghidra sidecar, MCP servers, skills, YAML templates, and an engine-runner split for service deployments.
- Windows-first (winget instructions, Docker-free operation), Linux supported. No telemetry.

## Operational security

- The console binds to `127.0.0.1` by default; every launch uses a per-launch token.
- Agent commands never run on the host: a disposable, capability-dropped, non-root container per execution, with memory/CPU/pids limits and a read-only rootfs.
- Network egress from agents only through a per-task proxy: allowlist + never-list (cloud metadata, RFC1918, docker subnets - refused even when a hostname resolves there) + DNS pinning + SOCKS5, with a tamper-proof decision audit and live revoke/deny from the console.
- Interception denylist is code-owned and always denies; ask rules wait for the operator; the opt-in scope gate asks before out-of-scope targets.
- Secrets (LLM keys, sessions) are sealed at rest with AES-256-GCM under `keys/secret.key` (0600); the console refuses to start on sealed data it cannot open. Back up `keys/` separately from the database - a database backup without the key cannot restore encrypted secrets.
- Release archives carry SHA-256 sums, a CycloneDX SBOM and build provenance attestations.
