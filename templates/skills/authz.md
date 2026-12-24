---
name: authz-playbook
tags: [auth, jwt, idor, authorization, session, roles, takeover]
---

# Authorization & session playbook

## IDOR: the enumeration shape

1. Find an object reference (order id, user id, document uuid) in any
   authenticated endpoint.
2. Baseline: your object, your session - the normal response.
3. Probe: the SAME reference with an incrementing/decrementing/guessed id,
   your session unchanged. A different user's data returned = IDOR.
4. Careful with UUIDs: pure-random UUIDs are not enumerable - report the
   exposure pattern honestly (sequential ints and short codes are; v4 UUIDs
   are not).

## JWT attacks, in order of cheapness

- `alg: none` - strip the signature, keep the payload, see if it verifies.
- Weak HMAC - common secrets (`secret`, `password`, the app's name); a
  hash-collision against a wordlist is fair game in the worker (bash +
  hashcat/john if present, or a python script).
- `kid` injection - path traversal / SQLi in the key id.
- Claim tampering - re-sign with `alg:none` or a cracked key; flip `role`,
  `admin`, `exp`.
- Always keep a REAL token as baseline; compare the server's response to
  the tampered one.

## Role A/B diffing

With two role cookies (the run's session A/B): replay the same endpoints
under role A and role B. Endpoints that answer differently for identical
requests map the authorization matrix. The proxy tool with header mutations
makes the A/B cheap.

## Session weaknesses

- Cookie flags (Secure/HttpOnly/SameSite) - report missing flags as low.
- Fixation: set-cookie before login vs after - does the session id change?
- Logout: does the old token still work afterwards?

## Honesty

An access-control gap is only proven with a DIFFERENTIAL (two roles, two
ids, two responses). One anomalous response is a hypothesis, not a finding.
