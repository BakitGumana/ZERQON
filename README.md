# ZERQON

An authorized-security-testing toolkit: web scanner, autonomous campaign engine, chat with tools, and a local console.

## ⚠️ DISCLAIMER - READ THIS FIRST

**THE AUTHOR IS NOT ACCOUNTABLE FOR ANY MISUSE OF THIS TOOL.**

This software is provided for **authorized security testing and education only**.

- You are 100% responsible for how you use it. Not the author. Not anyone else.
- Only scan systems you **own** or have **written permission** to test.
- Using this tool on targets without permission is **illegal**. If you do that, you alone face the consequences.
- The author accepts **zero liability** for any damage, data loss, legal action, or trouble of any kind caused by use or misuse of this software.
- The software is provided **AS IS, WITH NO WARRANTY** of any kind.

By downloading, building, or running ZERQON you accept every term above.

## Features

- 59 modules: 9 recon (DNS, subdomains, CT logs, Wayback, crawl, tech fingerprinting, ports, secrets, JS analysis) + 50 vulnerability checks (SQLi, XSS, DOM XSS, SSRF, IDOR, CORS, CSRF, GraphQL, subdomain takeover, exposed files, auth, business logic, and more)
- Verification engine: baseline diffing, soft-404 suppression, WAF detection, re-send reproducibility - findings are `vulnerable`, `suspected`, `inconclusive`, or `filtered`
- DOM XSS by real execution in headless Chrome/Edge (canaries confirmed twice)
- Autonomous campaign engine (`--engine v2`, PostgreSQL-backed): planner, workers, intent queue, evidence-bound findings
- Chat tier: ask questions, run tools, operator approval for anything risky
- Local web console (binds to `127.0.0.1` only): live scan view, evidence drawer, browser live view, reports in HTML / JSON / Markdown / SARIF
- Rate-limiting and pacing options to keep authorized scans low-noise
- Optional heavy tier (separate container image): metasploit, impacket, hydra and friends

## Quick start

Requires [Go 1.27.3+](https://go.dev/dl/) and Node.js/npm (once, to build the console UI). Chrome or Edge is needed only for the browser-based modules.

ZERQON uses PostgreSQL as its default store. Start it with Docker Compose (`docker compose up -d postgres`) or point the `ZERQON_PG_*` variables at your own instance. `ZERQON_DB=sqlite` is the local-file escape hatch.

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web && npm install && npm run build && cd ..
go build -o dist/zerqon.exe ./cmd/zerqon
```

Run it:

```bash
dist/zerqon.exe doctor                                    # environment check
dist/zerqon.exe scan https://target.example --mode safe   # CLI scan
dist/zerqon.exe scan https://target.example --engine v2   # autonomous campaign (needs PostgreSQL)
dist/zerqon.exe web                                       # web console (prints URL + token)
dist/zerqon.exe console                                   # terminal UI
dist/zerqon.exe roast https://target.example              # full pipeline
```

The console binds to `127.0.0.1` and picks a free port by default. Pin it with `--addr 127.0.0.1:8787`, or use `--pg-auto` to let it start the bundled PostgreSQL container.

## Windows install (short version)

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

## Scan modes (CLI)

Each module declares its minimum mode; a mode runs everything at or below it.

| Mode | Runs |
| --- | --- |
| `passive` | the 9 recon modules only (no active probing) |
| `safe` | recon + 14 checks: headers, exposed files, TLS, CVEs, API discovery, cloud, email security, CORS, CSRF, GraphQL, session, takeover, API security, cache deception |
| `active` | safe + 27 injection-family checks: SQLi, XSS, SSRF, IDOR, open redirect, host header, cache poisoning, CRLF, LFI, NoSQL, SSTI, prototype pollution, mass assignment, business logic, and more |
| `aggressive` | active + 9 checks: auth, auth matrix, browser rendering, DOM XSS, and more |
| `roast` | aggressive, all at once |

Pacing options (`--human-timing`, `--rotate-referer`, `--proxy-pool`, `--auto-backoff`, `--tls-rotate`, `--randomize-headers`, and more) keep authorized scans low-noise. `--waf-evasion` bundles the stealth preset. `--fail-on high --format sarif` turns a scan into a CI quality gate.

## Notes

- Findings are _potential_ issues - verify before acting.
- **Storage:** PostgreSQL is the default system of record. `ZERQON_DB=sqlite` uses the legacy local file. An old SQLite database can be brought over with `zerqon migrate import`.
- **Bring your own LLM:** ZERQON ships with no LLM provider, endpoint, model, or API key configured. To use the optional advisory AI, enter your own endpoint and model in the console under Settings → Local AI (or set `ZERQON_LLM_*` variables). The scanner and verification engine work without an LLM.
- The Python v1 implementation is archived under `legacy/` for reference.
- Docs: `docs/` (architecture, modules, safety, releasing, provenance).
- `doctor` checks the environment; `--enforce-scope` confines probes to the declared target (+subdomains).

## License

**GNU Affero General Public License v3.0** - see [LICENSE](LICENSE).

Copyright © 2026 **IloveSinigang666** - project home: <https://github.com/IloveSinigang666/zerqon>

## Disclaimer

ZERQON is distributed **AS IS**, without warranty of any kind, express or implied.

The author is **not accountable and accepts no liability** for any misuse of this tool, and for any direct or indirect damage, data loss, legal consequences, or harm of any kind resulting from its use or misuse by anyone.

You - and only you - are responsible for complying with all applicable laws and for obtaining authorization before testing any system you do not own. If you use ZERQON illegally, that is your choice and your responsibility alone.

By using this software you acknowledge and accept these terms in full.
