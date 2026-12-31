---
name: graphql
tags: [graphql, introspection, batching, field-authz, query-depth, aliases, mutation, idor]
---

# GraphQL security

One endpoint, many operations - GraphQL concentrates surface and often leaks
authorization at the field level. Start by mapping the schema, then test
access and abuse. ([[api-recon]] covers finding the endpoint.)

## Map the schema

1. **Introspection**: send the standard `__schema` introspection query. A full
   type/field/mutation dump is the map - and, if the endpoint is meant to be
   private, introspection being open is itself a (low) finding.
2. **Introspection disabled**: recover the schema from the served JS
   ([[api-recon]]), from field-suggestion errors ("did you mean ...?"), or
   persisted-query hashes. Note it as hardened, keep testing the operations
   you know.

## Field- and object-level authz (the real bugs)

- **BOLA/IDOR via node id**: query another user's object by id/global-id
  through a `node(id:)` or `user(id:)` field. Same differential proof as REST
  ([[api-security]]): victim object returned to the attacker session.
- **Field-level leak**: an object you ARE allowed to fetch exposing a field
  you should not see (email, token, internal flag) because authz is checked at
  the resolver, not the field. Request the sensitive field explicitly.
- **Mutations**: state-changing operations with weaker checks than the UI
  path - try admin/owner-only mutations with a low-priv session (BFLA).

## GraphQL-specific abuse

- **Batching / aliases**: send many operations in one request using aliases
  (`a: login(...) b: login(...)`) to bypass per-request rate limits - e.g.
  brute-forcing an OTP or login in one HTTP call. Demonstrate with a bounded
  set, not a flood (safe mode blocks volumetric abuse).
- **Query depth / cost**: deeply nested recursive queries can exhaust the
  server - this is DoS, excluded by most programs; report the MISSING depth
  limit as a lead, do not actually exhaust the service.
- **Injection passthrough**: arguments forwarded to SQL/NoSQL - test
  [[sqli]] / [[nosql-injection]] operators in variables.

## Reporting

Bind the exact query/mutation and variables, and quote the response field that
proves it ([[finding-evidence]]). State the authz boundary crossed and whose
data was exposed. Severity follows impact: cross-tenant data or admin mutation
is High/Critical; open introspection alone is low.
