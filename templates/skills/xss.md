---
name: xss
tags: [xss, reflected, stored, dom, csp, sanitizer, payload, javascript, injection]
---

# Cross-site scripting

XSS is proven by execution in the victim's origin, not by a payload appearing
in the response. A reflected string is a lead; JavaScript running under the
target's domain is the finding. Baseline first ([[methodology]]): capture the
unmodified reflection, then probe.

## Find the sink before the payload

1. **Reflected**: every parameter that echoes into the response is a
   candidate - query, path, header (Referer, User-Agent), and body fields.
   Send a unique benign marker (`zq7h3x`) first and `traffic_search` for where
   it lands: HTML body, attribute, `<script>`, URL, or event handler. The
   context decides the payload.
2. **Stored**: anything you submit that a later page renders - profile fields,
   comments, filenames, support tickets, log viewers. Plant the marker, then
   load every page that might display it (`browser` tool) and watch for
   execution. Stored XSS that fires in an admin panel is the high-impact case.
3. **DOM**: the server never sees it. Source (`location.hash`,
   `location.search`, `document.referrer`, `postMessage`) flows to a sink
   (`innerHTML`, `document.write`, `eval`, `setAttribute`). Read the JS
   bundles ([[api-recon]]) for the source→sink path, then trigger it in the
   `browser` and confirm execution.

## Payload to the context, not from a list

- HTML body: `<img src=x onerror=...>` / `<svg onload=...>`.
- Attribute: break out first (`"><svg onload=...>`), or stay in with an
  event handler if the quote is filtered.
- Inside `<script>`: close the string/tag (`';alert(1)//`, `</script>`).
- URL/href: `javascript:` scheme.
- Escape-aware: if `<` `>` `"` are encoded, the context may not need them
  (attribute/JS); if everything is encoded in every context, say so and move
  on - a reflection is not a finding.

## CSP and sanitizers are part of the verdict

A payload that lands but is blocked by CSP or stripped by a sanitizer
(DOMPurify, framework auto-escaping) is NOT confirmed. Check the
`Content-Security-Policy` header: a strict `script-src` with nonces/hashes
defeats injected inline script - report the sink honestly as "injectable but
CSP-blocked" rather than claiming execution. A bypass (unsafe-inline, a
whitelisted CDN hosting a gadget, a nonce you can predict) is its own,
stronger finding.

## Prove execution, not reflection

Confirmation is JavaScript running in the target origin. The cheapest proof
that survives retest ([[finding-evidence]]) is a stable marker, not
`alert(1)`:
- A payload that reads `document.domain` and writes it into the DOM, captured
  in the `browser` screenshot/DOM dump.
- An out-of-band callback that proves the script ran (payload fetches a
  unique URL; the hit, with the token, is the evidence).

Bind the request that injected it and quote the stored/reflected payload
verbatim. For stored XSS, bind two exchanges: the injection and the render.

## Impact raises the severity

Self-XSS (needs the victim to paste into their own console) is excluded by
most programs ([[bug-bounty-hackerone]]). Convert low to high by chaining:
reflected → steal a session cookie (if not HttpOnly) → account takeover;
stored in an admin view → admin session. Report the chain, not the alert.
