# Scraper v2 — the reconn methodology

The scraper implements a six-phase recon methodology: given a target URL,
fingerprint the stack, recover the client-side API surface, classify which
endpoints are openly readable, dump readable data, and report with
provenance. This document is the reference for how each phase works, where
it lives, and how to extend it.

## Phases

| Phase | Stage | Where |
|---|---|---|
| 0-1 baseline + discovery | `stageCrawl`, `probeDictionary`, `seedFromRobots/Sitemap` | run.go |
| 2 fingerprint | `stackSniffer`, `detectFingerprint`, grammar table | scraper.go, bundles.go, adapters.go |
| 3 surface extraction | `stageBundles` (bundle mining, sourcemaps, entity registries, head intel) | bundles.go, reconn.go |
| 4 posture probe | `stageAPIs` (verdict per path, schema, anon/authed permission map) | apis.go |
| 5 dump | `stageDump` (count-first, native paging, idempotent items) | reconn.go |
| 6 report | `exportMarkdown` (verdicts, config probes, exposures, request volume) | export.go |

## Verdict vocabulary

Every probed API path carries one verdict: `OPEN` (200 with data/empty),
`GATED` (401/403 — the route exists, beats ABSENT), `ABSENT` (404),
`SOFT_404` (200 with HTML on an API path — the SPA router swallowed it),
`THROTTLED` (429), `ERROR` (5xx/transport).

## Stack adapters

Adapters are data in `adapters.go` (`Grammar`), keyed by fingerprint name.
Adding a platform = one `registerGrammar` row + a fixture test; the runner
is never edited. Each row declares:

- `tells` — fingerprint evidence (bundle literals, origins, head prefixes)
- `derive` — entity collection paths from the discovered app id + names
- `countSuffix` / `countBody` / `countHead` — the count oracle
- `pageQuery` — native paging scheme (never assume offset)
- `configPath` / `configField` / `configOpenV` — the config/auth probe
- `pathShape` — the mount, for the router-fallback drop

Implemented: base44 (reference, complete), supabase, pocketbase, directus,
wordpress, appwrite, firebase (whole-path pulls), hasura (GET-only stub),
sanity (stub). The fingerprint table follows the reconn spec: minimum two
independent signals before an adapter drives probing; otherwise generic
(harvested literals only).

## Head intelligence

App ids and API prefixes ride the page head and inline state — the
analytics beacon (`/api/app-logs/{appId}/...`) names the live API mount even
when no bundle literal does. `mineHeadIntel` runs on every shell/content/
login page; the ids outrank bare hex constants in the app-id priority
(config anchor > path-embedded > head > hex), and prefixes prove the `/api/`
mount for grammars that need it.

## Sizing, dump, exposure

Count before paging: the count oracle (dedicated `/count` suffix, body
envelope, or header) decides whether a collection is pulled. The dump walk
pages with the grammar's native scheme, stores rows as idempotent scrape
items (`INSERT OR REPLACE` on scrape+entity+skip), and stops on a short
page, an identical page, or the row cap. PII-shaped fields (email, names,
tokens) in an anonymously readable collection raise an **exposure** record —
the quote-verified finding's evidence: endpoint, row count, fields, sample.
Authed-readable collections (session configured) are dumped with the session
client; exposure findings remain anonymous-only by definition.

## Environment knobs

- `ZERQON_CHAT_MAX_TURNS` — chat agent turn budget (default 10, cap 50)
- `ZERQON_LLM_TIMEOUT` — per-completion HTTP timeout (default 10m)
- `ZERQON_OLLAMA_THINK` — set `1`/`true` to keep a thinking model's hidden
  reasoning on; off by default because the JSON contracts need the visible
  reply, and reasoning-only output used to surface as a silent empty answer

## Non-negotiables

GET-only (write probes are Repeater plans, never fired); archive before
parse; foreign origins recorded never fetched; PII/secrets redacted in
standard exports (the operator-authed dump download is the full-values
dataset); authorized targets only.
