# Ghidra sidecar (governance E)

Native binary analysis for the v2 workers: seven `ghidra_*` tools that talk
to a headless Ghidra REST sidecar over an internal Docker network. Opt-in —
without the overlay every tool answers "not configured" and the campaign
runs HTTP-only, exactly as it did before.

## Start it

```sh
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
# panel environment:
ZERQON_GHIDRA_URL=http://ghidra:9090
```

`docker-compose.ghidra.yml` hardens the sidecar: internal network (no host
port, no egress), read-only rootfs, `cap_drop: ALL`, `no-new-privileges`,
bounded pids/memory/cpus. Binaries are **analyzed, never executed** — the
sidecar contract has no execution endpoint by design.

## The contract

The tools speak seven JSON endpoints under `ZERQON_GHIDRA_URL`:

| Endpoint | Method | Returns |
|---|---|---|
| `/status` | GET | `{"ready":bool,"busy":bool}` |
| `/analyze` | POST (multipart `file`) | `{"job_id":"..."}` |
| `/job/{id}` | GET | `{"state":"running\|done\|error","progress":N}` |
| `/functions` | GET | `[{"name":"...","address":"..."}]` |
| `/decompile/{name-or-address}` | GET | `{"code":"..."}` |
| `/strings` | GET | `[{"address":"...","value":"..."}]` |
| `/attack_surface` | GET | `{"exports":[...],"entry":[...],"ranked":[...]}` |

`ZERQON_GHIDRA_IMAGE` selects the sidecar image (any service implementing
this contract works); the analysis workspace lives on the sidecar's tmpfs —
uploads are capped at 256 MiB.

## Tools (worker tier)

`ghidra_status`, `ghidra_analyze`, `ghidra_job`, `ghidra_functions`,
`ghidra_decompile`, `ghidra_strings`, `ghidra_attack_surface` — registered
always, honest "not configured" results without the sidecar. The `ghidra`
skill pack (loaded via `load_skill`) carries the operator workflow: upload
→ analyze → survey strings/attack surface → read selectively.

## RE MCP (optional, config-only)

Reverse-engineering beyond Ghidra rides the existing MCP client — no core
code, just config. Example `~/.zerqon/mcp-servers.json` entry for a
containerized RE assistant:

```json
{
  "rea": {
    "command": ["docker", "run", "--rm", "-i", "--network", "none",
                "ghcr.io/example/rea-mcp:latest"],
    "allow": ["rea_list_formats", "rea_extract", "rea_disassemble"]
  }
}
```

Rules that already apply: per-server tool allowlists, namespaced tool names,
risk graded `network` by default, the same pipeline gates every call
(invariant 6). ZERQON ships the client integration; it does not ship or
endorse a specific `rea` image.

## Why the sidecar is opt-in

Ghidra is heavy (~1 GB class) and binary RE is rare in web-first
campaigns. Keeping it as an overlay keeps the default deployment light, and
the tools' honest refusal keeps a not-running sidecar from ever silently
degrading a campaign.
