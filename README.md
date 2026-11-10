# Roast My Website

Authorised website vulnerability assessment — with a **verification engine** that re-sends probes, diffs responses against baselines, and suppresses false positives before anything reaches your report.

| Landing | Web console |
| --- | --- |
| ![Landing page](docs/screenshots/landing.png) | ![Web console dashboard](docs/screenshots/dashboard.png) |

> [!CAUTION]
> **Authorised use only.** Only scan systems you own or have explicit written permission to test. Active scan modes require explicit confirmation.

## What it does

- **25 modules** — 8 recon (DNS, subdomains, CT logs, wayback, crawl, tech, ports, secrets) + 17 vulnerability checks (headers, CVEs, TLS, SQLi, XSS, SSRF, IDOR, open redirect, CORS, CSRF, GraphQL, subdomain takeover, exposed files, …)
- **Verification engine** — every candidate is verified before it becomes a finding: baseline diffing, soft-404 suppression, WAF detection, and re-send reproducibility rounds
- **Honest verdicts** — `vulnerable`, `suspected`, `inconclusive`, or `filtered`, each with a calibrated confidence score
- **Local web console** — dark terminal-style UI with a live scan view (module rail, event stream, findings feed), evidence drawer (request / response / diff / timeline), triage (confirm / false positive / ignore), and a modules browser. Binds to `127.0.0.1` only.
- **Reports** — HTML, JSON, Markdown, SARIF
- **Storage** — SQLite, with triage memory that remembers false positives across scans

## Quick start

Requires [Go 1.22+](https://go.dev/dl/). Node/npm only needed to rebuild the web UI.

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
dist/rmw.exe report --scan-id <id> --format html       # report from a stored scan
dist/rmw.exe doctor                                    # environment check
```

Passive and safe modes run without any flag. Active modes require `--i-have-permission` (or the checkbox in the console).

## Scan modes

| Mode | Command | Runs |
| --- | --- | --- |
| `passive` | `rmw recon example.com` | DNS, subdomains, certificate transparency, Wayback, tech, ports, crawl, secrets |
| `safe` | `rmw scan example.com --mode safe` | Recon plus headers, exposed files, TLS, CVEs, CORS, CSRF, GraphQL, session, takeover |
| `active` | `rmw scan example.com --mode active --i-have-permission` | Safe plus injection, XSS, SSRF, IDOR, open redirect, host header, cache deception |
| `aggressive` | `rmw scan example.com --mode aggressive --i-have-permission` | Active plus auth |
| `roast` | `rmw roast example.com --i-have-permission` | Full aggressive pipeline |

Passive and safe need no permission flag; everything above safe requires `--i-have-permission` (or the checkbox in the console).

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

See [LICENSE](LICENSE).
