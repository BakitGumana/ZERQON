# Modules

59 built-in modules, grouped by execution phase and mode gate. This page
mirrors `engine.DefaultRegistry()`. The always-accurate live version is:

```bash
zerqon scan <target> --dry-run    # the exact plan for your flags, zero requests
```

## Scan modes

| Mode | Built-in modules | Adds |
| --- | --- | --- |
| `passive` | 9 | discovery + passive recon only - zero probing |
| `safe` | 23 | the non-intrusive vuln checks |
| `active` | 50 | the probing checks (injection, XSS, SSRF, …) |
| `aggressive` / `roast` | 59 | browser rendering, OOB, business-logic abuse |

Mode gates are floors: a module with `min=active` never runs below
`active`, whatever mode you started. The engine records what each module
did (ran / errored / skipped with the reason) as scan coverage - the
report's *Module coverage* section renders it.

## Phase 0 - discovery (run first, feed `ScanShared`)

| Module | Checks | What it does |
| --- | --- | --- |
| `crawl` | 3 | Bounded same-site crawler. |
| `ct` | 2 | Certificate Transparency log search (crt.sh). |
| `dns` | 4 | Resolves the target's DNS records (A, MX, NS, SPF/DMARC). |
| `ports` | 1 | Common web-port probe. |
| `subdomains` | 1 | Subdomain enumeration: crt.sh + DNS brute of common names, verified resolving. |
| `tech` | 4 | Technology fingerprinting from headers and body signatures. |
| `wayback` | 2 | Historical URL discovery via the Wayback Machine CDX API (in-scope https rows only). |

## Phase 1 - recon (passive)

| Module | Checks | What it does |
| --- | --- | --- |
| `js_analysis` | 2 | Analyzes in-scope JavaScript files for endpoints and secrets. |
| `secrets` | 3 | Scans fetched pages for hardcoded secrets. |

## Phase 1 - vuln checks, `safe` and above

| Module | Checks | What it does |
| --- | --- | --- |
| `api_discovery` | 2 | Probes common API documentation and versioned paths. |
| `cloud` | 2 | Probes public object-storage buckets named after the target. |
| `cors` | 2 | CORS misconfiguration check. |
| `csrf` | 2 | CSRF protection check on forms. |
| `cve` | 2 | Version disclosure → known-CVE lookup (opt-in CISA KEV enrichment). |
| `email_security` | 2 | Checks email spoofing protections via DNS. |
| `exposed_files` | 5 | Sensitive file exposure checks. |
| `graphql` | 3 | GraphQL endpoint checks. |
| `headers` | 6 | Security header audit. |
| `playbook` | 7 | Product-specific checks derived from the detected stack (the brain's playbooks). |
| `session` | 2 | Session cookie hardening check. |
| `supply_chain_js` | 1 | Third-party scripts without subresource integrity. |
| `takeover` | 2 | Subdomain takeover probes. |
| `tls` | 3 | TLS/HTTPS configuration check. |

## Phase 1 - vuln checks, `active` and above

| Module | Checks | What it does |
| --- | --- | --- |
| `api_bola_deep` | 3 | Collection-level BOLA: harvest object ids from API collections, swap identity on the item route. |
| `api_security` | 3 | OWASP API Top 10: excessive data exposure, BFLA, rate-limit absence. |
| `auth_matrix` | 3 | Multi-role A/B: diffs access to privileged URLs across role A, role B and anonymous (needs `--auth-cookie-b`). |
| `cache_deception` | 1 | Web cache deception probes. |
| `cache_poisoning` | 2 | Unkeyed-header cache poisoning with a three-fetch proof. |
| `crlf` | 2 | HTTP response splitting / header injection via CRLF sequences. |
| `directory_bruteforce` | 2 | Directory enumeration with a real taxonomy: 200-unique / 403 / soft-404 baseline, one recursion level. |
| `email_injection` | 2 | Mail header injection (CRLF in email/subject fields) - suspected, echo-verified. |
| `header_reflection` | 3 | Reflected request headers and IP-trust bypass via proxy headers. |
| `host_header` | 2 | Host-header injection probes. |
| `idor` | 1 | Insecure direct object reference probes. |
| `injection` | 3 | SQL injection probes (error, boolean, time-based). |
| `jwt_deep` | 3 | JWT header-claim attacks: kid injection, key-location headers, active alg=none acceptance. |
| `lfi` | 3 | Local file inclusion: traversal and PHP wrapper payloads on file-shaped parameters. |
| `log4shell` | 3 | Active JNDI injection (CVE-2021-44228 class) confirmed via out-of-band callbacks. |
| `method_override` | 2 | Verb tampering via X-HTTP-Method-Override / _method on refusal-gated endpoints. |
| `nosql` | 2 | NoSQL operator injection ($ne/$gt/$regex) on JSON surfaces, paired-probe verified. |
| `oauth` | 3 | OAuth authorization-code interception: redirect_uri validation, token-in-URL leakage. |
| `open_redirect` | 1 | Open redirect probes. |
| `pollution` | 3 | Prototype pollution via __proto__/constructor merge shapes. |
| `reset_poison` | 2 | Password-reset host-header poisoning. |
| `saml` | 2 | SAML ACS differential: unsigned well-formed response accepted while malformed rejected. |
| `smuggling` | 3 | HTTP request smuggling (CL.TE / TE.CL) via the raw-socket transport, timing-differential verified. |
| `ssrf` | 2 | Server-side request forgery probes. |
| `ssti` | 4 | Server-side template injection via distinctive template-math canaries. |
| `websocket` | 3 | WebSocket handshake probes: unauthenticated connect, foreign-Origin acceptance (CSWSH), message reflection. |
| `xss` | 1 | Reflected XSS probes. |

## Phase 1 - vuln checks, `aggressive` only

| Module | Checks | What it does |
| --- | --- | --- |
| `auth` | 3 | Authentication surface checks. |
| `biz_logic` | 4 | Business-logic validation: negative quantities/prices on commerce forms. |
| `browser` | 2 | Renders crawled pages in a real headless browser (needs Chrome/Edge). |
| `dns_oob` | 2 | Out-of-band DNS interaction detection (needs `--oob-domain`). |
| `dom_xss` | 2 | Detects DOM-based XSS by real execution, not reflection (needs Chrome/Edge). |
| `http_oob` | 2 | Out-of-band (SSRF) detection via callback canaries (needs `--oob-domain`). |
| `mass_assign` | 5 | Privilege-field injection on state-changing forms (needs authenticated session). |
| `race_detect` | 3 | Race conditions on state-changing forms (parallel identical submits). |
| `stored_xss` | 2 | Second-order XSS: inject a marker, re-fetch consumer pages, require unescaped persistence. |

## Recon data sources (third parties)

The passive modules query public services on every scan. They retry
transient failures once and **log the reason when they yield nothing**
(visible in the scan log and the console event stream):

| Source | Used by | Notes |
| --- | --- | --- |
| `crt.sh` | `ct`, `subdomains` | frequently slow (15 s+) and 502s under load |
| `web.archive.org/cdx` | `wayback` | rate-limits aggressively (429/503); in-scope https rows only |

## User templates

YAML templates in the default template directories join the registry as
modules at startup (`template:<name>`); manage them with
`zerqon templates`. See `templates/example-admin-panel.yaml`.

## Selecting modules

```bash
zerqon scan <target> --modules subdomains,tech,wayback   # run a subset
```
