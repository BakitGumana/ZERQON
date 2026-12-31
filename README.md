<div align="center">

<img src="web/public/zerqon-logo.svg" width="84" alt="ZERQON logo" />

# ZERQON

**Autonomous offensive security that keeps its receipts.**

Scan a target, or let an AI plan the test, from one local console. Every finding comes with the evidence behind it.

[![Release](https://badgen.net/github/release/BakitGumana/ZERQON?label=release&color=6b34db)](https://github.com/BakitGumana/ZERQON/releases)
[![License](https://img.shields.io/github/license/BakitGumana/ZERQON?color=6b34db)](LICENSE)
[![CI](https://github.com/BakitGumana/ZERQON/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/BakitGumana/ZERQON/actions/workflows/go.yml)
[![Security](https://github.com/BakitGumana/ZERQON/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/BakitGumana/ZERQON/actions/workflows/security.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BakitGumana/ZERQON?color=6b34db)](go.mod)

<img src="docs/zerqon-landing.png" alt="The ZERQON console landing page" width="100%" />

</div>

> **Authorized use only.** ZERQON sends real requests to real targets. Run it only against systems you own or have written permission to test. See [docs/safety.md](docs/safety.md).

## What it does

- **Scans.** 59 modules map the target and check it for vulnerabilities. Each result is verified before it is reported.
- **Runs campaigns.** You give a goal; the AI plans it, tests in parallel and records its evidence. You can steer or stop it at any time.
- **Gives you the tools.** Scraper, content discovery, Repeater, captured traffic, a live browser and chat, all in one console.
- **Reports.** HTML, JSON, Markdown, SARIF and DOCX.
- **Stays under control.** AI commands run in a throwaway container, never on your machine, and risky ones wait for your approval.
- **Uses your own model.** Ollama or a hosted provider. The scanner needs no AI model at all.

## How it works

A scan checks every candidate before it becomes a finding:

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

A campaign lets the AI plan the work, and feeds what it learns back into the plan:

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

More detail in [How it works](docs/how-it-works.md).

## Quick start

You need [Go 1.27+](https://go.dev/dl/), Node.js and Docker. Docker runs the database and the sandbox. The browser-based checks also need Chrome or Edge.

```bash
git clone https://github.com/BakitGumana/ZERQON.git
cd ZERQON
npm --prefix web install
npm --prefix web run build
docker compose up -d postgres
go build -o dist/zerqon ./cmd/zerqon
dist/zerqon web
```

The last command prints the address and access token of your console.

On Windows, build and run it like this instead:

```powershell
go build -o dist\zerqon.exe .\cmd\zerqon
.\dist\zerqon.exe web
```

## Common commands

| Command | What it does |
| --- | --- |
| `zerqon web` | Open the web console |
| `zerqon doctor` | Check that your setup is ready |
| `zerqon scan https://target.example --mode safe` | Run a low-noise scan |
| `zerqon scan https://target.example --engine v2` | Run an autonomous campaign (needs an AI model) |
| `zerqon --help` | List every command |

## Documentation

- [Commands and settings](docs/reference.md)
- [How it works](docs/how-it-works.md) and [architecture](docs/architecture.md)
- [Scanner modules](docs/modules.md)
- [Safety](docs/safety.md)
- [Testing lab](lab/README.md)

## Security

Please report vulnerabilities privately through GitHub Security Advisories. See [SECURITY.md](SECURITY.md).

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
