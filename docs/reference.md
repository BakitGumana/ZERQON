# Reference

Every command and setting. For a first run, see the [README](../README.md).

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
| `ZERQON_TRAFFIC_RETENTION_DAYS` | Delete captured traffic older than this many days, every hour (off by default). The Traffic screen can delete old traffic without it. |
| `ZERQON_APPROVAL_TIMEOUT`, `ZERQON_CHAT_MAX_TURNS` | Approval queue timeout, chat turn cap. |
| `ZERQON_MCP_CONFIG` | MCP server config path. |
| `ZERQON_SKILLS_DIR`, `ZERQON_WORDLIST_DIR` | Skills and hammer wordlist drop folders. |
| `ZERQON_GHIDRA_URL` | Ghidra sidecar endpoint. |
| `ZERQON_UNTRUSTED_BOUNDARY` | `0` disables the untrusted-output framing (dev only). |

## MCP servers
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

## Docker Compose

```bash
git clone https://github.com/BakitGumana/ZERQON.git
cd ZERQON
docker compose up --build
```

This starts PostgreSQL and the console. Note: the Compose deployment runs the scanner and console; sandboxed agent commands need a Docker daemon reachable from the `zerqon` container, so on plain Docker Desktop hosts the command tier fails closed (HTTP tools keep working) - run the binary on the host for the full autonomous tier.

## Install notes

- **Windows:** `winget install Git.Git GoLang.Go OpenJS.NodeJS.LTS` installs the build tools. The exe is unsigned, so SmartScreen may block it: choose _More info_, then _Run anyway_.
- **Console address:** the console picks a free port. Pin one with `zerqon web --addr 127.0.0.1:8787`.
- **Database:** `zerqon web --pg-auto` starts the bundled PostgreSQL container for you. To use your own server, set the `ZERQON_PG_*` variables above.
- **Missing console UI:** if the console shows a placeholder page, run `npm --prefix web run build` and build the binary again.

## Development

```bash
npm --prefix web ci
npm --prefix web run build
go test ./...
```

More pages: [releasing](releasing.md), [provenance](PROVENANCE.md), [advisory review](advisory-review.md), [Ghidra sidecar](ghidra.md).
