---
name: nosql-injection
tags: [nosql, mongodb, injection, operator-injection, auth-bypass, json, bson]
---

# NoSQL injection

Document stores (MongoDB and friends) are injectable through operator and
type confusion, not SQL syntax. The classic win is authentication bypass; the
deeper one is blind data extraction. Baseline the normal query first
([[methodology]]).

## Operator injection

When a JSON body feeds a query unsanitized, inject query operators where the
app expects a scalar:
- Auth bypass: `{"user":"admin","pass":{"$ne":null}}` or `{"$gt":""}` - a
  match that ignores the real password. A successful login without the
  password is the finding.
- `$regex` for blind extraction: `{"pass":{"$regex":"^a"}}` and walk the value
  character by character off the true/false response differential.
- `$where`, `$expr` and server-side JS (if enabled): can reach evaluation -
  treat an executable `$where` as potential RCE and prove with a timing
  control.

## Type confusion & parameter pollution

- Form/query params parsed into objects: `user[$ne]=x` (PHP/Express turn
  `a[b]=c` into nested objects) injects an operator through a urlencoded
  request that never looked like JSON.
- Array vs string: sending `param[]=x` where a string is expected can bypass
  equality checks.

## GraphQL and REST wrappers

A [[graphql]] or REST layer over Mongo often forwards filters - test the same
operators in variables and filter arguments.

## Prove the differential

Confirmation is the behavioral diff: the operator payload authenticates or
returns data the scalar did not. For blind `$regex` extraction, the proof is
the true/false oracle plus a few extracted characters - enough to demonstrate,
not a full dump ([[bug-bounty-platforms]] safe-harbor). Bind the request and
quote the response that proves the bypass ([[finding-evidence]]).

## Reporting

Auth bypass is High/Critical; blind extraction scales with what the collection
holds. State the operator used, the endpoint, and the concrete evidence (the
account you logged into without a password, the characters you extracted).
Authorization issues behind the query belong to [[api-security]].
