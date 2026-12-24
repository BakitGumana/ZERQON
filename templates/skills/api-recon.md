---
name: api-recon
tags: [api, recon, endpoints, openapi, swagger, js, routes, scraper]
---

# API surface discovery

The API is bigger than the UI. Find every route the backend serves before
probing anything.

## Where routes hide (in priority order)

1. **The scraper already found them**: run the scrape chain first -
   `stageBundles` mines JS for URL literals and fetch/axios call sites;
   `stageAPIs` walks the discovered same-host GET surface. Read
   `/api/scrapes/{id}/harvest` before doing anything manual.
2. **JS bundles the crawl missed**: `browser` tool → open the app, then
   `content` on the chunk files under `/_next/static/`, `/assets/`,
   `/static/js/`. Fetch/axios call sites, `fetch("...")` templates and
   router tables are plain text in the bundles.
3. **Spec files at the well-known paths**: `/openapi.json`, `/swagger.json`,
   `/swagger/v1/swagger.json`, `/api-docs`, `/graphql` (introspection),
   `/.well-known/openapi`, `/api/v1/...` version probes. The `api_discovery`
   module sweeps these in safe mode - check its findings first.
4. **Wayback/CT already collected** (v1 recon): assets from the `ct` and
   `wayback` modules name endpoints that may still answer.

## Verify, don't assume

- Every candidate route gets ONE request via the `http` tool (it records the
  exchange and gives you a TrafficID - keep it for evidence).
- Status taxonomy: 200-with-body (live), 401/403 (exists, gated - worth
  authz testing), 404-with-HTML (soft - compare against the target's real
  404 body), 405 (exists, wrong method - try others).
- A 200 on `/api/users` without auth is a finding candidate; a 200 on
  `/api/users/1` with full record detail is an IDOR candidate (see the
  api-security skill).

## Bring the results home

- Hosts, URLs and route parameters: `insert_assets` is not a worker tool -
  put them in a `record_fact` (title = the route, body = method + status +
  what it returned) so the planner and later workers see the map.
- Bulk scan output (nuclei/httpx runs over the route list): write the file
  into the task dir and `ingest_scan_output` - the results become assets,
  facts and candidate findings in one step.

## Reporting

An API map without proof is a hint. Report only routes with a recorded
exchange (`bind_finding_traffic`), and say what the response contained.
