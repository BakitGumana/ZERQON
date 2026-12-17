# ZERQON

ZERQON is an open-source **Go** tool for authorized website vulnerability
assessment and OSINT reconnaissance. The v1 Python implementation is
archived under `legacy/` for reference only.

## Features

- **59 built-in modules** — 9 recon (DNS, subdomains, CT logs, Wayback,
  crawl, tech, ports, secrets, JS analysis) + 50 vulnerability checks,
  plus your own YAML templates
- **Verification engine** — every candidate is verified before it becomes
  a finding: baseline diffing, soft-404 suppression, WAF honesty, and
  re-send reproducibility rounds
- **Honest verdicts** — `vulnerable`, `suspected`, `inconclusive`, or
  `filtered`, each with a calibrated confidence score
- **Polite-scan kit** — rate-limiting preset, proxy pool, UA/Referer rotation,
  payload encoding, DNS-over-HTTPS, TLS/JA3 variety, and more
- **Local web console** — live scan view, evidence drawer, triage,
  recon/brain/extracted screens. Binds to `127.0.0.1` only
- **ffuf-parity hammer** — `zerqon hammer` for content discovery
- **Reports** — HTML, JSON, Markdown, SARIF
- **Storage** — SQLite, with triage memory that remembers false positives
  across scans

## Quick start

Requires [Go 1.22+](https://go.dev/dl/). The web console additionally
needs Node.js/npm once to build its UI.

```bash
git clone https://github.com/IloveSinigang666/zerqon.git
cd zerqon
cd web && npm install && npm run build && cd ..   # web console UI only
go build -o dist/zerqon ./cmd/zerqon
```

```bash
dist/zerqon doctor                                # environment check
dist/zerqon recon example.com                     # passive recon only
dist/zerqon scan https://target.example --mode safe
dist/zerqon scan example.com --dry-run            # plan with ZERO requests
dist/zerqon web                                   # console on 127.0.0.1:8080
dist/zerqon report --scan-id <id> --format html
```

## Where to go next

- [Architecture](architecture.md) — how the engine, modules and
  verification pipeline fit together
- [Modules](modules.md) — every module with its mode gate and behavior
- [Safety](safety.md) — authorization rules and legal notes

## Safety

Only scan systems you own or have explicit written permission to test.
See [safety.md](safety.md).
