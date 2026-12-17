# Security Policy

## Scope

ZERQON is an offensive-security testing tool. This policy covers
vulnerabilities IN ZERQON itself: the console, the scan engine, the policy
pipeline, the sandbox and the storage layer.

## What belongs here

- A ZERQON scan can reach a target the operator did not authorize (a scope
  gate that fails open)
- The policy pipeline can be bypassed by a tool call (invariant 6)
- A command-shaped tool escapes the sandbox (invariant 8)
- Sealed credentials (LLM profile keys, saved sessions) can leak at rest or
  in API responses
- The console exposes more than 127.0.0.1 without the operator asking for it
- A crafted scan target can execute code in the console process (the
  untrusted-boundary framing fails)

## What does NOT belong here

- "The scanner found a vulnerability in my site" - that is the tool working
- Findings produced against a target you are not authorized to test - the
  operator owns scope; ZERQON refuses out-of-scope URLs by default, and
  disabling that is a decision, not a vulnerability
- Features the README documents as aggressive (stealth presets, heavy tier)

## How to report

Open a private security advisory via GitHub's "Report a vulnerability"
button on the repository (Security tab). Do not open a public issue for
anything in scope above.

Include: the commit hash, the console/CLI command, and the smallest
reproduction you can. A failing test is the best report.

## Response

- Acknowledgment within 7 days
- Fix or mitigation plan within 30 days for anything that breaks an
  invariant above
- Credit in the changelog unless you prefer otherwise

## Authorized use

ZERQON sends real requests to real targets. Run it only against systems you
own or have written permission to test. The operators of the target can see
and log everything the tool sends.
