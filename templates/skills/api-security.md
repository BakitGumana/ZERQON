---
name: api-security
tags: [api, bola, idor, bfla, authz, mass-assignment, diff, jwt]
---

# API authorization testing

APIs fail at the object and function level: which record, which action, who
is asking. The `idor` and `api_security` modules sweep; your job is the
chained, deliberate version.

## BOLA / IDOR (object level)

1. Collect two identities' worth of record IDs (your session's from the
   captured exchanges via `traffic_search`; a second one from registration,
   a public listing, or sequential IDs).
2. Re-request identity A's record WITH identity B's credentials: swap the
   cookie/bearer on the `http` tool (or use the `proxy` tool on the captured
   exchange — it mutates and re-sends with a TrafficID).
3. Proof is the DIFFERENTIAL: A's data returned to B, status 200.
   `diff_identity` compares two recorded exchanges and tells you
   request_matches / body_equal / credentials same-or-different — the
   output IS the finding's evidence chain. Values are never returned, so
   quote the fields yourself from the exchanges you opened.

## Mass assignment

On profile/settings PUT/PATCH endpoints: add fields the UI never sends —
`"role":"admin"`, `"is_admin":true`, `"verified":true`. One field changed
and the response reflects it = candidate; confirm with a second read after
a fresh login.

## Function-level (BFLA)

For every state-changing endpoint you mapped (api-recon skill), try it with
the LOWEST-privilege session you hold. A 200 instead of 403 on an admin
action is the finding; capture both the attempt and the admin-side effect
read (list the created object as the admin) before reporting.

## JWT hygiene

`jwt_deep` module covers the classics (none-alg, kid injection, weak
secret). Your manual addition: decode the token, flip the role/tenant
claims, re-sign with `alg:none`, and watch whether the API honors it — one
request each, recorded, quoted.

## Reporting

Every authz finding needs three exchanges bound as evidence: the victim
record, the attacker request, and the attacker's successful read. Two
exchanges prove access; three prove whose access.
