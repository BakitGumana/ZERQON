<div align="center">

<img src="web/public/zerqon-logo.svg" width="84" alt="ZERQON logo" />

# ZERQON

**Authorized security testing that keeps its receipts.**

Local-first offensive security: a scanner, autonomous campaigns, chat with tools, and a local console — with every finding tied to the evidence that proves it.

[![Release](https://badgen.net/github/release/IloveSinigang666/zerqon?label=release&color=6b34db)](https://github.com/IloveSinigang666/zerqon/releases)
[![License](https://img.shields.io/github/license/IloveSinigang666/zerqon?color=6b34db)](LICENSE)
[![CI](https://github.com/IloveSinigang666/zerqon/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/IloveSinigang666/zerqon/actions/workflows/go.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/IloveSinigang666/zerqon?color=6b34db)](go.mod)

[Quick start](#quick-start) · [Install](#install) · [How it works](#how-it-works) · [Features](#features) · [Configuration](#configuration) · [Security](#security)

</div>

---

ZERQON is a local-first, authorized-security-testing toolkit. It is not a chat wrapper around a scanner: modules probe, the verification engine judges, and the autonomous engine plans, executes and records. Every finding carries the evidence that earned its verdict — request/response proof, re-send reproducibility, and an honest severity.

- **Evidence-first.** Findings are `vulnerable`, `suspected`, `inconclusive` or `filtered`, with confidence and proof attached.
- **Autonomy with brakes.** Approvals, denylists, budgets, sandboxing and egress boundaries are part of the run, not an afterthought.
- **Bring your own model.** ZERQON ships with no LLM provider, endpoint, model or API key configured. Local Ollama or hosted OpenAI-compatible providers are opt-in.
- **Local by default.** The console binds to `127.0.0.1`, uses a per-launch token, and keeps your data on your machine.

> **Authorized use only.** ZERQON sends real requests to real targets. Run it only against systems you own or have written permission to test. See [Security](#security) and [docs/safety.md](docs/safety.md).

---

## Quick start

Requires [Go 1.27.3+](https://go.dev/dl/) and Node.js/npm (once, to build the console UI). Chrome or Edge is needed only for the browser-based modules.

ZERQON uses PostgreSQL as its default store. Start it with Docker Compose (`docker compose up -d postgres`) or point the `ZERQON_PG_*` variables at your own instance. `ZERQON_DB=sqlite` is the local-file escape hatch.

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web && npm install && npm run build && cd ..
go build -o dist/zerqon ./cmd/zerqon
```

Run it:

```bash
dist/zerqon doctor                                    # environment check
dist/zerqon scan https://target.example --mode safe   # CLI scan
dist/zerqon scan https://target.example --engine v2   # autonomous campaign (needs PostgreSQL)
dist/zerqon web                                       # web console (prints URL + token)
dist/zerqon console                                   # terminal UI
dist/zerqon roast https://target.example              # full pipeline
```

The console binds to `127.0.0.1` and picks a free port by default. Pin it with `--addr 127.0.0.1:8787`, or use `--pg-auto` to let it start the bundled PostgreSQL container.

---

## Install

### Build from source

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web && npm install && npm run build && cd ..
go build -o dist/zerqon ./cmd/zerqon
```

### Docker Compose

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
docker compose up --build
```

This starts PostgreSQL and the ZERQON console. The UI is embedded in the binary, so the container needs no extra static files.

### Windows install (short version)

```powershell
winget install Git.Git GoLang.Go OpenJS.NodeJS.LTS
cd $env:USERPROFILE\Desktop
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web; npm install; npm run build; cd ..
go build -o dist\zerqon.exe .\cmd\zerqon
.\dist\zerqon.exe web
```

Open the URL the command prints. It binds to `127.0.0.1` on a free port and includes a per-launch token. If SmartScreen blocks the exe, it is unsigned: _More info_ → _Run anyway_ (or build it yourself, as above).

### Release artifacts

Tag pushes build cross-platform archives, SHA-256 sums, a CycloneDX SBOM, build provenance attestations, and a multi-arch GHCR image. See [docs/releasing.md](docs/releasing.md).

---

## How it works

ZERQON runs in three layers:

1. **Scan.** Recon and vulnerability modules run in waves. The brain profiles the target between waves so probes adapt to the target's noise, parameters and stack.
2. **Verify.** Candidates pass through baseline diffing, soft-404 suppression, WAF honesty and re-send reproducibility before they become findings.
3. **Act.** The autonomous engine plans goals, claims intents, runs tools through a policy pipeline, and writes evidence-bound findings back. The chat tier and advisory local AI sit on top of the same evidence, never above it.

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

---

## Features

### Evidence-first scanning
- 59 built-in modules: 9 recon + 50 vulnerability checks.
- Verification engine: baseline diffing, soft-404 suppression, WAF detection, re-send reproducibility.
- DOM XSS by real execution in headless Chrome/Edge.
- Honest verdicts: `vulnerable`, `suspected`, `inconclusive`, `filtered`.

### Autonomy with brakes
- Autonomous campaign engine (`--engine v2`): planner, workers, intent queue, evidence-bound findings.
- Policy pipeline: approvals, denylists, budgets, sandbox and egress boundaries.
- Chat tier: ask questions, run tools, operator approval for anything risky.
- Optional heavy tier (separate container image): metasploit, impacket, hydra and friends.

### Console and reporting
- Local web console on `127.0.0.1` with a per-launch token.
- Live scan view, evidence drawer, browser live view, repeater, traffic workbench.
- Reports in HTML / JSON / Markdown / SARIF.
- Pacing options to keep authorized scans low-noise.

### Local AI, your models
- ZERQON ships with no LLM provider, endpoint, model or API key configured.
- Local Ollama or hosted OpenAI-compatible providers are opt-in.
- Advisory AI never overrides the engine's verdicts.
- API keys are sealed at rest and never returned to the client.

### Platform
- PostgreSQL as the default system of record, SQLite as a local escape hatch.
- Docker Compose stack, multi-arch GHCR image, cross-platform release archives.
- YAML templates, skills, MCP tools, and an optional Ghidra sidecar.
- No telemetry.

---

## Configuration

| Variable | Purpose |
| --- | --- |
| `ZERQON_DB` | `postgres` (default) or `sqlite`. |
| `ZERQON_PG_HOST` | PostgreSQL host. |
| `ZERQON_PG_PORT` | PostgreSQL port. |
| `ZERQON_PG_USER` | PostgreSQL user. |
| `ZERQON_PG_PASSWORD` | PostgreSQL password. |
| `ZERQON_PG_DBNAME` | PostgreSQL database name. |
| `ZERQON_PG_SSLMODE` | PostgreSQL TLS mode. |
| `ZERQON_LLM_ENABLED` | Turn the local AI tier on. |
| `ZERQON_LLM_URL` | LLM endpoint. |
| `ZERQON_LLM_MODEL` | LLM model tag. |
| `ZERQON_LLM_PROVIDER` | `ollama` or `openai`. |
| `ZERQON_LLM_ALLOW_REMOTE` | Allow non-loopback LLM endpoints. |

Bring an old SQLite database across with:

```bash
zerqon migrate import
```

---

## Development

```bash
npm --prefix web ci
npm --prefix web run build
go test ./...
```

Docs live under [`docs/`](docs/):

- [Architecture](docs/architecture.md)
- [Modules](docs/modules.md)
- [Safety](docs/safety.md)
- [Releasing](docs/releasing.md)
- [Advisory review](docs/advisory-review.md)
- [Provenance](docs/PROVENANCE.md)

---

## Security

Please report vulnerabilities privately through GitHub Security Advisories. See [SECURITY.md](SECURITY.md).

Operational posture:

- The console binds to `127.0.0.1` by default.
- Each console launch uses a per-launch token.
- LLM keys and saved sessions are sealed at rest.
- Tool calls pass through approvals, denylists and budgets.
- Autonomous runs use sandboxing and egress boundaries.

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
