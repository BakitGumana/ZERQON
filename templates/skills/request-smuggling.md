---
name: request-smuggling
tags: [request-smuggling, desync, http, cl-te, te-cl, cache-poisoning, cache-deception, h2, proxy]
---

# Request smuggling & cache attacks

A front-end and back-end disagree on where one request ends, so attacker bytes
become the PREFIX of the next user's request - or a cache stores the wrong
thing for everyone. These are high-impact but easy to break a live site with;
proceed with maximum care and keep every test bounded.

## Caution first

Desync and cache poisoning can affect OTHER real users of a production target.
That risk makes them close to the DoS/impact line many programs forbid. Before
testing: confirm the program's rules allow it, keep payloads benign, target
your own requests/paths, and never poison a cache entry that serves real
users. When in doubt, report the detectable desync condition rather than a
full exploit. Safe mode blocks volumetric/destructive actions - keep it on.

## HTTP request smuggling (desync)

- **Classic variants**: CL.TE and TE.CL - conflicting `Content-Length` and
  `Transfer-Encoding` headers interpreted differently by front vs back end.
  Obfuscated TE (`Transfer-Encoding: chunked` with spacing/casing tricks) is
  how the disagreement is induced.
- **Detection safely**: a timing-based probe that delays only if the back-end
  waits for bytes that never come - the delay vs a control is the signal
  ([[methodology]] timing rule), without smuggling a payload into a victim.
- **HTTP/2 downgrade**: h2.TE/h2.CL where a front-end rewrites HTTP/2 to
  HTTP/1 - check if the target downgrades.

## Cache poisoning & deception

- **Poisoning**: an unkeyed input (a header like `X-Forwarded-Host`, or a
  query param the cache ignores) that changes the response and gets cached -
  so the poisoned response is served to others. Demonstrate on a value that
  affects only YOUR view (a reflected unkeyed header into a self-contained
  response), never one that harms other users.
- **Deception**: trick the cache into storing a sensitive authenticated page
  under a static-looking path (`/account.css`) so it is served unauthenticated.
  Prove by retrieving your own cached sensitive response from a second,
  unauthenticated session.

## Reporting

Bind the exact byte sequences / headers and the observed effect
([[finding-evidence]]); describe the front/back-end disagreement precisely.
State impact (request hijack, cache poisoning scope) and explicitly document
that you limited the test to yourself. If you only detected the condition, say
"desync condition detected, exploitation not performed to avoid user impact" -
that is responsible and still reportable.
