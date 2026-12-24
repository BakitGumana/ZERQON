# Architecture

ZERQON v2 is a single Go binary (`cmd/zerqon`) with the console UI
separately built from `web/src` into `web/dist` (served by the binary).
The v1 Python implementation is archived under `legacy/`.

```
                    ┌──────────────────────────────────────────────┐
 target ──────────► │ core.Engine                                  │
                    │  wave 0: discovery modules (recon, phase 0)  │
                    │  brain:   target model between the waves     │
                    │  wave 1:  probing modules (+ user templates) │
                    └────────┬──────────────────┬──────────────────┘
                             │ candidates       │ assets
                             ▼                  ▼
                    ┌────────────────┐   ┌─────────────────────┐
                    │ detection.Sink │   │ storage (SQLite)    │
                    │ verification   │   │ scans/findings/     │
                    │ pipeline       │   │ assets/evidence     │
                    └───────┬────────┘   └─────────────────────┘
                            │ verified findings
                            ▼
                    reports (HTML/JSON/Markdown/SARIF), web console,
                    chaining engine, advisory local-AI triage
```

## Package map (`internal/`)

| Package | Role |
| --- | --- |
| `core` | The shared contracts: `Module`, `ModuleContext`, `Engine`, `Scope`, settings, event bus, scan shared state, request budget |
| `engine` | The module registry (`DefaultRegistry`) and the `--dry-run` planner |
| `modules/recon` | Discovery modules: dns, subdomains, ct, wayback, crawl, tech, ports, secrets, js_analysis |
| `modules/vuln` | The probing checks (headers, injection, xss, ssrf, …) |
| `detection` | Candidate verification pipeline and the chaining engine |
| `brain` | Target model built between the waves: parameter classification, noise profiling, auth picture, playbooks |
| `httpclient` | Rate-limited client every in-scope request goes through (the polite-scan pacing options live here) |
| `storage` | SQLite persistence: scans, findings, assets, evidence, triage memory, workspaces |
| `report` | HTML / JSON / Markdown / SARIF renderers |
| `cli` | Cobra command tree (`scan`, `recon`, `roast`, `web`, `console`, `hammer`, `report`, …) |
| `web` | Local web console server + runner (binds `127.0.0.1` only) |
| `tui` | Terminal UI runner |
| `templates` | YAML template loading + the `TemplateModule` adapter |
| `hammer` | ffuf-parity content discovery engine |
| `scraper` | Standalone website scraper (crawl, JS mining, API walk) |
| `agent` | LLM-driven discovery agent |
| `analyst`, `llm` | Advisory local-AI triage of stored findings (post-scan, never affects verdicts) |
| `oob` | Self-hosted out-of-band callback listener |
| `doh` | DNS-over-HTTPS resolver |
| `notify` | Completion webhooks (generic/Discord/Slack) |
| `bench` | Precision/recall benchmarking harness |

## Execution model

- **Two waves.** Modules declaring `Phase() == 0` (discovery: crawl, dns,
  tech…) complete before phase-1 probing modules start, so probing
  modules read the crawl/JS/DNS results from `ScanShared`.
- **Brain between the waves.** After discovery, the brain profiles the
  target (noise, parameters, auth) and the model rides along in
  `ScanShared`; attack modules read it instead of guessing.
- **Hard bounds.** Every module runs under a wall-clock deadline
  (20 min default) with panic recovery; a module can wedge at most
  itself, never the scan.
- **Shared budget.** `MaxRequests` is a scan-wide budget enforced by
  `ModuleContext.CanRequest`; every counted request is honest in the UI.
- **Scope.** Confinement is opt-in (`--enforce-scope`): by default the
  allowlist is inert and the operator owns the target list. Third-party
  OSINT lookups (crt.sh, Wayback CDX) use a dedicated patient client
  with retry - and log why when a source yields nothing.

## Verification pipeline

A module never reports a finding directly - it emits a *candidate* into
`detection.Sink`, which runs: baseline diffing against the target's
measured response noise, soft-404 suppression, WAF-interaction honesty
(blocked probes become `filtered`, never "vulnerable"), triage memory
(remembered false positives across scans), and re-send reproducibility
rounds. Survivors get a verdict (`vulnerable` / `suspected` /
`inconclusive` / `filtered`) and a calibrated confidence score.

## Persistence

SQLite at `os.UserConfigDir()/zerqon/zerqon.db` (on Windows
`%APPDATA%\zerqon\zerqon.db`), schema-managed, WAL, foreign keys on.
Every scan row carries module-coverage metadata (what ran, errored or
was skipped with the reason - rendered by the report's coverage
section), and the assets table holds the recon map each scan drew.

## Extending

- **Code:** implement `core.Module` (`Name`, `MinMode`, `Run`) and add
  it to `engine.DefaultRegistry`.
- **No code:** YAML templates in the default template dirs are loaded
  into the registry as modules at startup (`zerqon templates`).
