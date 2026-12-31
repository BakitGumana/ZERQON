---
name: cors-misconfig
tags: [cors, origin, acao, credentials, csrf, data-theft, preflight, wildcard]
---

# CORS misconfiguration

A permissive CORS policy lets an attacker's page read authenticated responses
from the target in the victim's browser - cross-origin data theft. The bug is
in the response headers; the impact is what those headers let a foreign origin
read. Baseline the normal response headers first.

## Test the Origin reflection

Send requests with a crafted `Origin` header and read what comes back:
- **Reflected origin + credentials**: `Access-Control-Allow-Origin` echoes
  your arbitrary `Origin` AND `Access-Control-Allow-Credentials: true`. This
  is the serious one - any site can read the victim's authenticated data.
- **null origin**: `Origin: null` reflected with credentials - reachable from
  a sandboxed iframe, so exploitable.
- **Weak allowlist**: suffix/prefix matching (`target.com.evil.com`,
  `eviltarget.com`), trusting any subdomain (then find an XSS/takeover on a
  subdomain - see [[xss]], [[cloud-takeover]]), or `http://` allowed alongside
  `https://`.
- **Wildcard `*`**: broad but browsers forbid `*` WITH credentials, so
  `*`-only on authenticated data is usually not exploitable - say so rather
  than over-claiming.

## Confirm it actually reads data

The header is the lead; the finding is reading a response that should be
origin-protected. Confirm the endpoint (a) returns sensitive, authenticated
data and (b) relies on the cookie/session the browser auto-sends. An endpoint
that needs a custom header or a bearer the attacker page cannot set is NOT
exploitable via CORS - note it and move on. Prove with a request carrying the
victim-style credentials and the malicious `Origin`, showing the ACAO/ACAC
pair and the data body.

## Reporting

Bind the request+response showing the reflected `Origin`, the
`Access-Control-Allow-Credentials: true`, and the sensitive body
([[finding-evidence]]). State the concrete data a foreign origin can read and
why (which origin is trusted, under what credentials). Severity scales with
the data exposed; a reflected-origin-with-credentials on PII is High. CSRF
(state change, not read) is a different bug - keep them distinct.
