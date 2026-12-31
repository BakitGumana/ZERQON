---
name: deserialization
tags: [deserialization, insecure-deserialization, gadget, java, php, dotnet, pickle, ruby, rce]
---

# Insecure deserialization

Deserializing attacker-controlled data can instantiate objects whose
construction runs code - a gadget chain to RCE. High impact, but confirmation
is delicate: prove execution without running anything destructive.

## Spot serialized data

- **Java**: base64 starting `rO0AB` (hex `ac ed 00 05`); `Content-Type`
  `application/x-java-serialized-object`; `viewstate`, `jsessionid`-adjacent
  blobs.
- **PHP**: `O:8:"stdClass":...`, `a:2:{...}` in cookies, hidden fields, caches.
- **.NET**: `__VIEWSTATE`, BinaryFormatter blobs, JSON with `$type`.
- **Python**: pickle (often base64), YAML (`!!python/object`).
- **Ruby**: Marshal blobs, YAML.
- **Node**: serialized objects in cookies, `node-serialize` `_$$ND_FUNC$$_`.

## Probe before you weaponize

1. Confirm the blob is deserialized server-side: tamper one byte and watch for
   a deserialization-specific error (class-not-found, type mismatch) vs a
   generic 400. The error naming a deserializer is the lead.
2. Identify the stack and available gadgets. Public gadget chains
   (ysoserial for Java/.NET, phpggc for PHP) map library → chain; the presence
   of a vulnerable library (from [[codeaudit]] or leaked [[secrets-exposure]]
   source) tells you which.

## Prove safely

The confirmation is a SAFE, observable side effect, never a destructive
payload:
- An out-of-band callback (DNS/HTTP with a unique token) proves the chain
  executed.
- A bounded command (`id`, `sleep` with a timing control per [[methodology]]).
Do NOT drop a shell, write files, or run anything persistent - safe mode
blocks destructive actions and the program's safe-harbor requires minimum
proof ([[bug-bounty-platforms]]).

## Reporting

RCE via deserialization is Critical. Bind the request carrying the crafted
blob and quote the OOB hit or command output ([[finding-evidence]]). Name the
format, the library/gadget chain, and the exact safe command used. If you
could only trigger an error (deserialization confirmed, chain not built), say
so - it is still a real finding at lower severity.
