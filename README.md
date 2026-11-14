# Roast My Website

Authorised website vulnerability assessment — with a **verification engine** that re-sends probes, diffs responses against baselines, and suppresses false positives before anything reaches your report.

| Landing | Web console |
| --- | --- |
| ![Landing page](docs/screenshots/landing.png) | ![Web console dashboard](docs/screenshots/dashboard.png) |

> [!CAUTION]
> **Authorised use only.** Only scan systems you own or have explicit written permission to test. Active scan modes require explicit confirmation.

## What it does

- **31 modules** — 9 recon (DNS, subdomains, CT logs, Wayback, crawl, tech, ports, secrets, JS analysis) + 22 vulnerability checks (headers, CVEs, TLS, API discovery, cloud buckets, email security, SQLi, XSS, DOM XSS, SSRF, IDOR, open redirect, CORS, CSRF, GraphQL, subdomain takeover, exposed files, auth, host header, cache deception, session, browser rendering)
- **Verification engine** — every candidate is verified before it becomes a finding: baseline diffing, soft-404 suppression, WAF detection, and re-send reproducibility rounds
- **Honest verdicts** — `vulnerable`, `suspected`, `inconclusive`, or `filtered`, each with a calibrated confidence score
- **DOM XSS by execution** — the `dom_xss` module renders pages in headless Chrome/Edge and only reports canaries that actually execute in a DOM sink, confirmed twice
- **YAML templates** — write your own path/match checks without code (see `templates/example-admin-panel.yaml`)
- **Stealth kit** — WAF-evasion preset bundle, proxy pool, UA/Referer rotation, browser-realistic header noise, human timing, auto-backoff, CAPTCHA handling, payload encoding, parameter pollution, path normalization, HTTP/1.1⇄2 rotation, chunked + padded bodies, DNS-over-HTTPS, TLS/JA3 fingerprint rotation
- **Local web console** — live scan view (module rail, event stream, findings feed), evidence drawer (request / response / diff / timeline), triage, modules browser, template manager, per-scan settings. Binds to `127.0.0.1` only.
- **Reports** — HTML, JSON, Markdown, SARIF
- **Storage** — SQLite, with triage memory that remembers false positives across scans

## Quick start

Requires [Go 1.22+](https://go.dev/dl/). Node/npm only needed to rebuild the web UI. The `browser` and `dom_xss` modules need Chrome or Edge installed (auto-detected, skipped honestly otherwise).

```bash
git clone https://github.com/IloveSinigang666/roastmywebsite.git
cd roastmywebsite
go build -o dist/rmw.exe ./cmd/rmw
```

**Windows — easiest:** double-click `dist\rmw.exe`. It asks for confirmation, then starts the web console on `127.0.0.1` and offers to open your browser.

Or from the command line:

```bash
dist/rmw.exe scan https://target.example --mode safe   # CLI scan
dist/rmw.exe web                                       # web console (http://127.0.0.1:8080)
dist/rmw.exe console                                   # terminal UI
dist/rmw.exe roast https://target.example --i-have-permission   # full pipeline
dist/rmw.exe report --scan-id <id> --format html       # report from a stored scan
```

## Scan modes

| Mode | Command | Runs |
| --- | --- | --- |
| `passive` | `rmw recon example.com` | DNS, subdomains, CT, Wayback, tech, ports, crawl, secrets |
| `safe` | `rmw scan example.com --mode safe` | Recon plus headers, exposed files, TLS, CVEs, API discovery, cloud, email security, CORS, CSRF, GraphQL, session, takeover |
| `active` | `rmw scan example.com --mode active --i-have-permission` | Safe plus injection, XSS, SSRF, IDOR, open redirect, host header, cache deception |
| `aggressive` | `rmw scan example.com --mode aggressive --i-have-permission` | Active plus auth, browser, DOM XSS |
| `roast` | `rmw roast example.com --i-have-permission` | Full aggressive pipeline |

Passive and safe need no permission flag; everything above safe requires `--i-have-permission` (or the checkbox in the console).

## Stealth flags

`--waf-evasion` enables the full bundle. Individual techniques: `--jitter`, `--rotate-ua`, `--proxy-pool`, `--randomize-headers`, `--rotate-referer`, `--human-timing`, `--payload-encoding`, `--waf-adapt`, `--auto-backoff`, `--captcha-action`, `--rotate-protocol`, `--chunked`, `--pad-requests`, `--param-pollution`, `--normalize-paths`, `--doh`, `--tls-rotate`. All are also available as toggles in the console Settings screen.

## Rebuilding the web console (optional)

The repo ships without the built UI. To build it:

```bash
cd web
npm install
npm run build    # outputs to web/dist, which rmw serves automatically
```

## Notes

- Findings are *potential* issues — always verify before acting. The engine already suppresses the common soft-404 false positives, but manual verification still matters.
- The Python v1 implementation is archived under `legacy/` for reference.
- Scan results live in `%APPDATA%\roastmywebsite\rmw.db` (SQLite).

## License

Licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE).

Copyright © 2026 **IloveSinigang666** — original author and project home: <https://github.com/IloveSinigang666/roastmywebsite>

If you copy or modify this project, the AGPL-3.0 requires you to keep this copyright notice and license intact, state your changes, and share your modified source (including when you run it as a network service). Copies that strip this attribution and claim original authorship are license violations and are subject to takedown.
