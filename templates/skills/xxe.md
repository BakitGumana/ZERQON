---
name: xxe
tags: [xxe, xml, external-entity, file-read, ssrf, oob, dtd, soap, svg, docx]
---

# XML external entity (XXE)

Any endpoint that parses XML with external entities enabled can be made to
read local files, reach internal services (SSRF - see [[ssrf]]), or exfiltrate
data out-of-band. Baseline a normal XML request first ([[methodology]]).

## Find the XML surface

XML hides in more than `Content-Type: application/xml`:
- SOAP APIs, SAML assertions, RSS/Atom, sitemap uploads.
- File formats that are XML inside: `.docx`, `.xlsx`, `.svg`, `.xml`
  configs - an image/document upload ([[file-upload-traversal]]) can be an
  XXE vector.
- REST endpoints that also accept XML if you flip the `Content-Type` from
  `application/json` to `application/xml`.

## The probes

1. **Classic file read**: declare an entity pointing at a local file and
   reference it where the response echoes a value:
   `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]>` then `&x;` in a
   reflected field. A hostname/passwd line in the response is the proof.
2. **SSRF**: point the entity at an internal URL or cloud metadata
   (`http://169.254.169.254/...`). A response body or timing difference shows
   reach. Chain to [[cloud-takeover]] for IMDS impact.
3. **Blind / OOB**: no reflection → use an external DTD on your host that
   defines a parameter entity exfiltrating file contents to your server. The
   callback carrying the data (or just the hit with a unique token) is the
   evidence.
4. **Billion-laughs / entity expansion is DoS** - excluded by nearly every
   program and blocked by safe mode. Do NOT send it; note the parser's entity
   handling as a lead instead.

## Verify, don't over-read

Read ONE non-sensitive marker file to prove file access (`/etc/hostname`, a
known app path), not `/etc/shadow` or user data. For SSRF via XXE, one request
to an internal endpoint proves reach. Extraction stops at proof
([[bug-bounty-platforms]] safe-harbor).

## Reporting

Bind the request with the entity declaration and quote the leaked line
([[finding-evidence]]). State what the entity reached (local file / internal
service / OOB) and the maximum impact (arbitrary file read, SSRF to metadata)
honestly against what you actually demonstrated.
