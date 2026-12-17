---
name: subdomain-recon
tags: [recon, subdomains, subfinder, httpx, katana, dns, assets]
---

# External surface expansion

The sandbox has subfinder, httpx and katana. The v1 recon modules (subdomains,
ct, wayback) already swept passively at scan time — this skill is the deeper,
deliberate pass for campaigns.

## Enumeration

- `sub_enum` tool: `["subfinder","-d","<domain>","-silent"]`. For depth add
  `-passive` (certificate/CT data only, zero target traffic) first, then the
  active sweep.
- Cross-check with the campaign's existing assets (`record_fact` trail and
  the recon module findings) — enumeration without dedup produces noise the
  planner has to wade through.

## Validation

Every discovered name gets ONE httpx probe:
`["httpx","-l","/task/subs.txt","-silent","-status-code","-title"]`.
Alive-and-different is the signal: a title or status that does not match the
apex's wildcard response. Dead names are dropped — no asset, no finding.

## Where the surface actually is

- NXDomain-but-CT-listed: takeover candidates (the v1 `takeover` module
  sweeps these with fingerprints; your fact should name which).
- Same-IP clusters: shared infrastructure → virtual-host routing tests.
- New-origin apps (dev., staging., api., admin.): hand each to the
  api-recon workflow — they historically run older, softer builds.

## Bring it home

- Alive, non-wildcard hosts: `record_fact` each (title = the host, body =
  status + title + what makes it distinct), and `ingest_scan_output` the
  httpx JSONL for the asset rows.
- Anything you then probe: record the exchange, quote it. A subdomain
  finding follows the same evidence chain as every other (finding-evidence
  skill).

## Noise discipline

One enumeration pass per campaign. Re-running subfinder every intent burns
budget and adds duplicate facts the stagnation gate will eventually flag.
