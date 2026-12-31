---
name: open-redirect
tags: [open-redirect, redirect, oauth, ssrf, phishing, allowlist, bypass, next-url]
---

# Open redirect

On its own an open redirect is low severity (most programs rate it
Low/Informational), but it is a force-multiplier: it leaks OAuth tokens, seeds
SSRF, and gives phishing a trusted domain. Test it, then look for the chain.

## Find the redirect params

Any parameter that controls where the browser goes next:
`?next=`, `?url=`, `?return=`, `?redirect=`, `?dest=`, `?continue=`,
`?returnTo=`, `?callback=`, plus login/logout and OAuth `redirect_uri`.
Baseline the intended redirect, then substitute an attacker host.

## Bypass the allowlist

Servers try to pin the redirect to their own domain; common breaks:
- Scheme-relative: `//evil.com`, `/\evil.com`, `/%2f%2fevil.com`.
- Subdomain/suffix confusion: `evil.com/trusted.com`,
  `trusted.com.evil.com`, `trusted.com@evil.com` (userinfo), `evil.com#trusted.com`.
- Encoding: double-encoded slashes, backslashes, whitespace/newline tricks.
- Whitelisted-domain-hosted redirect: an open redirect on an allowed domain
  chained into the strict one.

Confirmation is a 3xx `Location` (or a client-side `location=`) pointing at
your host, or the browser actually landing there (`browser` tool).

## The chains that raise severity

- **OAuth token theft**: if the vulnerable param is an OAuth `redirect_uri`,
  the victim's `code`/token is delivered to your host ([[auth-session]]) -
  that is account takeover, not a redirect.
- **SSRF seed**: a server-side fetch that follows the redirect ([[ssrf]]).
- **Credential phishing / open-in-app**: a trusted-domain link that lands on
  attacker content - state the realistic impact.

## Reporting

Bind the request and quote the `Location` header pointing off-domain
([[finding-evidence]]). Report the bare redirect honestly as Low unless you
demonstrate a chain - and if you do, report the CHAIN (token theft, SSRF) as
the finding, with the redirect as the enabling step.
