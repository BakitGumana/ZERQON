# Scraper — Locked Implementation Plan

Standalone website scraper ("Scraper" screen): dump everything a target site
exposes — pages, digests, raw HTML, JS bundles, API surface — read-only,
same-host, budgeted. Combines the crawl plan, the deep-dive methodology
(bundle mining, backend fingerprinting, API walk, schema capture) and the
write-probe resolution (plan-only; executed by the operator in the Repeater).

## Locked decisions
- **Dump contents:** full digest + raw HTML (gzip) per page.
- **UI:** new dedicated Scraper screen, own nav item.
- **Trigger:** standalone runs only — never part of scans/missions.
- **PII:** full values visible in the UI; masked in every export.
- **Ceiling:** GET-only (+ opt-in OPTIONS/HEAD). The scraper NEVER sends
  POST/PUT/PATCH/DELETE — write tests are emitted as a probe plan and fired
  by the operator via the Repeater. Guardlist test unchanged.

## Pipeline — one run, three stages
```
Stage A: crawl pages ──► Stage B: mine bundles ──► Stage C: probe same-host APIs
```

### Stage A — crawl (GET, same-host, budgeted)
- Seed: target + robots.txt (Sitemap lines harvested; Disallow paths probed
  as advisory hidden-path candidates) + sitemap.xml <loc> entries +
  /manifest.json when referenced.
- BFS, same-host only, fragments stripped, normalized dedupe, per-path-prefix
  cap 20 (kills calendar/search URL explosions).
- Dictionary pass: once the link graph drains, a built-in common-path list
  (+ robots Disallow paths) is probed — one GET each, capped 50; live
  responses enter the queue for a second BFS round. Hidden-but-public
  pages (admin panels, backup dirs, debug scripts) are linked from nowhere,
  so this is the only way they surface; misses leave no trace in the dump.
- Harvest pass (default on): per captured page, records persist as
  scrape_items (type "harvest"):
  - `table-row`: every HTML table row bound to its headers (the digest
    now parses tables; caps 20/page, 50 rows, 12 cols, 200 chars/cell)
  - `contact`: emails/phones/socials aggregated site-wide (read-time
    grouping merges sources per value)
  - `file`: documents exposed — directory-listing rows with size/date,
    doc-extension links — cataloged, never downloaded by default
  - `kv`: label:value leakage in text + comments (hosts, versions,
    filesystem paths, db names)
- Document downloads: opt-in (`download_files`), GET-only, ≤20 files/run,
  ≤20 MB/file, counted into the byte ceiling; PDF/Office metadata mined
  into the file record. Only mineable types (pdf, doc/x, xls/x, ppt/x)
  are fetched — everything else stays cataloged.
- Collection stage (`collections`): enumerate a named <select> from the
  stored digests and fetch each per-item view template ({id}/{label}
  substituted, same-host enforced). Every view is a real page (digest +
  raw HTML) that runs through the harvester. Select options are captured
  as `list-item` records; each captured view as `item-view`.
- Classification per page:
  - `spa-shell`: body < 8KB AND #root/#app/#__next AND >= 1 module script
    -> enqueue scripts into Stage B
  - `login`: 401/403, or 200 + password form + < 4KB + no headings
  - `waf-empty`: 200 + < 512B + no text (never counted as "empty site")
  - `json`: content-type JSON -> schema capture, no link extraction
  - `asset`: non-HTML media -> recorded, not parsed
  - else `content`
- Per-page digest: title, meta/OG, headings, text stats, links (internal/
  external/mailto/tel/social), images, forms + fields, HTML comments,
  emails + phones (full values in UI), socials, script list, provenance.

### Stage B — bundle mining (cap 20, sha256 each)
- Fetch same-host bundles from shells + <script src>; discover sibling
  chunks via import("...") / chunk- literals.
- Regex harvest on raw minified text with +/-200 char context (no Node/AST):
  path literals, absolute origins, fetch/axios call sites, entities\.(\w+),
  path:"...", secrets (js_analysis patterns).
- Source-map attempt per bundle (URL+".map"): 200+JSON = high-value record.
- Backend fingerprint (classification only): base44 / Supabase / Firebase /
  Hasura / custom. Vendor hostnames recorded, NEVER fetched.

### Stage C — same-host API walk (cap 25, sequential GET)
- Candidates: harvested /api literals + fingerprint-derived paths on the
  TARGET ORIGIN ONLY.
- Status taxonomy per path: 200-data | 200-empty | 401 | 403 | 404 | err.
- Schema capture from first JSON record: keys, types, defaults, is_sample,
  _id fields as FK candidates.
- Param probes on 200s: limit/skip/sort/fields, <= 4/path, <= 40 total.
- Permission map: walk re-runs authed when session configured
  (auth_cookie, or new memory-only auth_bearer) -> anon-vs-authed per path.
- OPTIONS probe (opt-in): record Allow header.
- **Write-probe PLAN** for writable-looking paths: {POST, empty body,
  expected validation error, is_sample target, risk note}. The scraper never
  sends it — the UI prefills the Repeater and the operator fires.

## Budgets
| Resource    | Cap                                      |
|-------------|------------------------------------------|
| Pages       | 50 default (1–500), 20 per path-prefix   |
| HTML        | 2 MB/page gzip, 200 MB total hard stop   |
| Bundles     | 20 (2 MB each), <= 20 map attempts       |
| API paths   | 25 GETs + <= 25 opt-in OPTIONS           |
| Path dict   | 50 GETs (built-in + robots Disallow)     |
| Harvest     | 500 rows · 1000 records · 200 files/run  |
| Downloads   | opt-in, <= 20 files, <= 20 MB each       |
| Collections | 200 options/select · 2000 items · 500 views/run |
| Param probes| <= 4/path, <= 40 total                   |
| Concurrency | 1 scrape, requests serialized + limited  |

## Storage (internal/storage, new tables)
- `scrapes(id, workspace_id, target, status, options, started_at, finished_at,
  page_count, bundle_count, api_count, total_bytes, stop_why)`
- `scrape_pages(id, scrape_id, url, kind, code, digest_json, html_gz)`
- `scrape_items(id, scrape_id, type, url, data_json)` — bundles, api paths,
  schemas, secrets, probe plans.
- Full PII/values live in the local DB by decision (like raw HTML); exports
  redact.

## API (internal/web/scraper.go)
- POST /api/scrape — start -> 202, 409 while one runs
- GET /api/scrape — active status (UI polls ~1.5s)
- GET /api/scrapes — list per workspace
- GET /api/scrapes/{id} — summary + page digests (no HTML)
- GET /api/scrapes/{id}/pages/{pid} — full digest + gunzipped HTML
- POST /api/scrapes/{id}/stop · DELETE /api/scrapes/{id}
- GET /api/scrapes/{id}/export?format=json|md|csv|zip — REDACTED; zip bundles
  all HTML + manifest

## Redaction (internal/scraper/redact.go)
Export path only: emails jo****@domain.com, phones keep last 2, secrets ->
first 4 chars + sha256 fingerprint, Bearer/cookie values never exported.

## Frontend (web/src/screens/scraper.tsx)
- Nav item + command-palette entry; empty state (target, max-pages slider,
  toggles: raw HTML / probe APIs / params / OPTIONS); running state (stage
  progress, current URL, bytes, Stop); results (kind strip, filters, search,
  sortable page table); drawer tabs: Overview · Text · Links · Forms ·
  Emails/Socials · Comments · Bundles · API & Schemas · Probe plan · Raw HTML.
- Probe-plan rows carry "Load in Repeater" prefill buttons.

## Tests
- Unit: classification thresholds, literal harvest, fingerprints, redaction,
  scope filter (external link recorded-not-fetched), path-prefix cap, gzip
  round-trip, budget stop.
- Integration (httptest): 5-page site + SPA shell + fake BaaS grammar on the
  same host; assert crawl count, bundle mining, chunk discovery, map-404,
  walk statuses, schema capture, auth-flip permission map, ZERO non-GET
  requests, export redaction.
- Web tests: 409-while-running, stop, delete, export headers.
- Gate: gofmt -> go build -> go vet -> full suite -> -race -> npm build ->
  dist rebuild -> live e2e scrape -> README section.

## Phases
1. Backend (package, stages A–C, storage, API, redaction, tests) — ~60%
2. Frontend (screen, drawer, exports, nav/palette) — ~35%
3. Gate + live verify + docs — ~5%
