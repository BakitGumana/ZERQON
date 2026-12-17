# ZERQON

| Landing                                       | Web console                                              |
| --------------------------------------------- | -------------------------------------------------------- |
| ![Landing page](docs/screenshots/landing.png) | ![Web console dashboard](docs/screenshots/dashboard.png) |

> **Authorized use only.** ZERQON sends real requests - scanner probes,
> fuzzing, exploit proofs - to real targets. Run it only against systems you
> own or have written permission to test. Scope is enforced by default
> (out-of-scope URLs are refused) and every operator-visible verdict is
> evidence-backed, but the operator owns authorization. The target can see
> and log everything this tool sends.

## What it does

- **42 modules** — 9 recon (DNS, subdomains, CT logs, Wayback, crawl, tech, ports, secrets, JS analysis) + 33 vulnerability checks (headers, CVEs, TLS, API discovery, cloud buckets, email security, SQLi, XSS, DOM XSS, SSRF, IDOR, open redirect, CORS, CSRF, GraphQL, subdomain takeover, exposed files, auth, host header, cache deception, session, browser rendering, brain, playbooks, SSTI, prototype pollution, mass assignment, header reflection, reset poisoning, race detection, business logic, auth matrix)
- **Verification engine** — every candidate is verified before it becomes a finding: baseline diffing, soft-404 suppression, WAF detection, and re-send reproducibility rounds
- **Honest verdicts** — `vulnerable`, `suspected`, `inconclusive`, or `filtered`, each with a calibrated confidence score
- **DOM XSS by execution** — the `dom_xss` module renders pages in headless Chrome/Edge and only reports canaries that actually execute in a DOM sink, confirmed twice
- **YAML templates** — write your own path/match checks without code (see `templates/example-admin-panel.yaml`)
- **Stealth kit** — WAF-evasion preset bundle, proxy pool, UA/Referer rotation, browser-realistic header noise, human timing, auto-backoff, CAPTCHA handling, payload encoding, parameter pollution, path normalization, HTTP/1.1⇄2 rotation, chunked + padded bodies, DNS-over-HTTPS, TLS/JA3 fingerprint rotation
- **Local web console** — live scan view (module rail, event stream, findings feed), evidence drawer (request / response / diff / timeline), triage, modules browser, template manager, per-scan settings. Binds to `127.0.0.1` only.
- **Reports** — HTML, JSON, Markdown, SARIF
- **Storage** — SQLite, with triage memory that remembers false positives across scans

## Quick start

Requires [Go 1.22+](https://go.dev/dl/), plus Node.js/npm **once** to build the web console UI (the repo ships without it). The `browser` and `dom_xss` modules need Chrome or Edge installed (auto-detected, skipped honestly otherwise).

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web && npm install && npm run build && cd ..
go build -o dist/zerqon.exe ./cmd/zerqon
```

Or from the command line:

```bash
dist/zerqon.exe scan https://target.example --mode safe   # CLI scan
dist/zerqon.exe web                                       # web console (http://127.0.0.1:8080)
dist/zerqon.exe console                                   # terminal UI
dist/zerqon.exe roast https://target.example   # full pipeline
dist/zerqon.exe report --scan-id <id> --format html       # report from a stored scan
```

## Installing on Windows (with the web console)

### 1. Install the tools (once)

Open **PowerShell** and run — or install each from its website if you prefer:

```powershell
winget install Git.Git
winget install GoLang.Go
winget install OpenJS.NodeJS.LTS   # builds the web console UI
```

Close and reopen PowerShell afterwards so the updated `PATH` is picked up. Chrome or Edge is only needed for the `browser` and `dom_xss` modules — every recent Windows 10/11 machine already ships Edge, so you're covered.

### 2. Get and build the tool

```powershell
cd $env:USERPROFILE\Desktop        # or wherever you keep projects
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon

# build the web console UI (skip only if you want CLI-only use)
cd web
npm install
npm run build                       # outputs to web\dist, which zerqon serves automatically
cd ..

# build the executable
go build -o dist\zerqon.exe .\cmd\zerqon
```

### 3. Start the web console

**Easiest:** double-click `dist\zerqon.exe` in File Explorer. It asks for confirmation, starts the console, and offers to open your browser.

Or from PowerShell:

```powershell
.\dist\zerqon.exe web
```

Then open **http://127.0.0.1:8080** in your browser. The console is bound to `127.0.0.1` only — nothing is reachable from the network. Enter a target on the **Scan** screen, pick a mode, tick the permission checkbox, and GO; findings appear live and are stored for the Findings/History screens.

> If port 8080 is taken, use another: `.\dist\zerqon.exe web --addr 127.0.0.1:9000`

### Troubleshooting

- **`go` / `npm` / `git` is not recognized** — restart PowerShell after installing; Windows only refreshes `PATH` on new sessions.
- **Console shows "console UI not built"** — you skipped the `npm install && npm run build` step in `web\`.
- **Windows SmartScreen blocked the exe** — it's unsigned; click _More info_ → _Run anyway_, or build it yourself as above.
- **Chrome/Edge not found** — the browser modules skip themselves honestly; install Chrome or point `zerqon` at your browser if prompted.

## Brain missions (web console)

In the console you don't pick an aggression ladder — you tell the brain what to **do**. Each mission resolves to an internal module ladder and a budget footprint:

| Mission               | What the brain does                                                                 | Budget | Authorization                                |
| --------------------- | ----------------------------------------------------------------------------------- | ------ | -------------------------------------------- |
| **Recon**             | Map only — assets, JS intel, stack, extracted inventory. Zero probing.              | ¼      | none                                         |
| **Analyst** (default) | Find and verify — honest verdicts, baseline-diffed, no exploitation emphasis.       | 1×     | none                                         |
| **Pentester**         | Proof of impact — chains, breach paths, read-only extraction evidence.              | 1.2×   | permission checkbox **+ typed confirmation** |
| **Auditor**           | Everything — full crawl, every module, maximum coverage with a completeness report. | 2×     | permission checkbox                          |

The **analyst → pentester handoff**: select findings on the Findings screen (one click selects all vulnerable + suspected) and hit **⛓ Pentest this**. The child run inherits the parent's target model — noise profile, filter profiles, parameter semantics — so its probes start calibrated with zero re-profiling, and the report records the lineage.

The pentester mission has a hard read-only ceiling, enforced by a guardlist test: proof of access and extraction through captured request/response evidence - never writes, deletes, or volume that could damage the target.

## Website scraper (web console)

The **Scraper** screen is a standalone website dump - separate from scans, own budget, read-only:

- **Crawl** same-host pages (seeded from robots.txt sitemaps + sitemap.xml), each stored as a digest (title, headings, links, forms, comments, emails, phones, tech) plus gzipped raw HTML. Every page is classified honestly - `content`, `spa-shell`, `login`, `waf-empty` (a 200 with no text is a bot wall, not an empty site), `json`, `error`.
- **Mine JS bundles**: URL literals, fetch/axios call sites, routes, entity names and credential-shaped secrets, each with a context window; sibling chunk discovery; source-map probes; backend fingerprinting (base44 / Supabase / Firebase / Hasura).
- **Walk the same-host API surface**: one GET per discovered path, status taxonomy (200-data / 200-empty / 401 / 403 / 404), schema capture from the first record, tiny limit/skip/sort/fields probes, and the anon-vs-authed **permission map** when a session cookie or bearer is configured.
- **Write tests are planned, never fired**: the scraper sends GET requests only. The empty-POST schema oracle is emitted as a probe plan you execute yourself (copy button, or paste into the Repeater).
- Caps: 50 pages default (500 hard), 20 per path prefix, 2 MB HTML/page, 200 MB total, 20 bundles, 25 API paths. One scrape at a time; stoppable; partial results survive.
- **Exports** (Markdown / JSON / CSV / ZIP with all raw HTML) are redacted server-side: emails, phones and secrets are masked in every export - full values are console-only.

## Scan modes (CLI)

The CLI keeps the classic ladder; the console missions resolve to these internally.

| Mode         | Command                                                      | Runs                                                                                                                       |
| ------------ | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `passive`    | `rmw recon example.com`                                      | DNS, subdomains, CT, Wayback, tech, ports, crawl, secrets                                                                  |
| `safe`       | `rmw scan example.com --mode safe`                           | Recon plus headers, exposed files, TLS, CVEs, API discovery, cloud, email security, CORS, CSRF, GraphQL, session, takeover |
| `active`     | `rmw scan example.com --mode active`     | Safe plus injection, XSS, SSRF, IDOR, open redirect, host header, cache deception                                          |
| `aggressive` | `rmw scan example.com --mode aggressive` | Active plus auth, browser, DOM XSS                                                                                         |
| `roast`      | `rmw roast example.com`                  | Full aggressive pipeline                                                                                                   |

No permission flags or confirmations: launching a scan is the operator's decision. Host
confinement to the declared target is opt-in via `--enforce-scope` (or `enforce_scope` in
the API); by default probes, redirects and crawls follow wherever the target's pages lead.

## Stealth flags

`--waf-evasion` enables the full bundle. Individual techniques: `--jitter`, `--rotate-ua`, `--proxy-pool`, `--randomize-headers`, `--rotate-referer`, `--human-timing`, `--payload-encoding`, `--waf-adapt`, `--auto-backoff`, `--captcha-action`, `--rotate-protocol`, `--chunked`, `--pad-requests`, `--param-pollution`, `--normalize-paths`, `--doh`, `--tls-rotate`. All are also available as toggles in the console Settings screen.

## Rebuilding the web console

The built UI is not committed to the repo, so you must build it once before using the web console (see the install steps above). Re-run it whenever you change anything under `web/src`:

```bash
cd web
npm install
npm run build    # outputs to web/dist, which zerqon serves automatically
```

## CI pipelines

`--fail-on` turns a scan into a quality gate: the process exits non-zero when any finding reaches the given severity, and `--format sarif` emits GitHub-compatible results.

```yaml
# .github/workflows/security.yml
name: security-scan
on:
  schedule: [{ cron: "0 4 * * 1" }] # weekly
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: "1.22" }
      - run: go build -o zerqon ./cmd/zerqon
      - run: ./zerqon scan https://your-staging-target.example --mode safe --fail-on high --format sarif --output sarif.json
        env:
          ZERQON_PERMISSION: "true" # only scan targets you are authorised to test
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: sarif.json }
```

`--notify-webhook` posts a completion summary (Discord/Slack/generic JSON) so the team sees results without opening the console.

## Notes

- Findings are _potential_ issues — always verify before acting. The engine already suppresses the common soft-404 false positives, but manual verification still matters.
- The Python v1 implementation is archived under `legacy/` for reference.
- Scan results live in `%APPDATA%\zerqon\zerqon.db` (SQLite).

## License

Licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE).

Copyright © 2026 **IloveSinigang666** — original author and project home: <https://github.com/IloveSinigang666/zerqon>

If you copy or modify this project, the AGPL-3.0 requires you to keep this copyright notice and license intact, state your changes, and share your modified source (including when you run it as a network service). Copies that strip this attribution and claim original authorship are license violations and are subject to takedown.
