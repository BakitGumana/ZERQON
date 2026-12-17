---
name: content-discovery
tags: [ffuf, fuzz, directories, wordlists, dir_fuzz, brute, discovery]
---

# Content discovery

What the crawl cannot see — unlinked paths, backups, versioned files,
admin areas behind no link — needs a wordlist. The sandbox ships ffuf and
`/opt/wordlists` (common.txt, api.txt, subdomains.txt, params.txt).

## When to fuzz

After the crawl (its sitemap + link graph is exhausted) and only against
hosts that answered: a dead host returns nothing worth a request. Pick the
wordlist by what you saw — `api.txt` for JSON-first apps, `common.txt` for
classic servers.

## Running ffuf well

- `dir_fuzz` tool: `["ffuf","-u","<url>/FUZZ","-w","/opt/wordlists/common.txt",
  "-mc","200,204,301,302,307,401,403","-of","json","-o","/task/fuzz.json"]`.
- Filter noise, don't collect it: `-fs <size>` on the standard 404 body,
  `-fc 404`. A wildcard-serving host needs the baseline size first —
  request one random path, note its size, filter it. The verifier's
  soft-404 suppression will kill unfiltered noise, and the kill counters
  will name you in the waterfall.
- `-rate 50` when the target throttles; ffuf matching a 429 wall is noise.

## Triage the hits

A fuzz hit is a LEAD. For each distinct 200/403:

1. Fetch it once with the `http` tool (recorded exchange, TrafficID).
2. Classify: real page, auth gate (worth credential/authz testing), soft-404
   clone, empty 200 (the v1 honesty rules call this a waf-empty, not a hit).
3. Real content → `record_fact` with what it is; exploitable (admin panel,
   exposed config, versioned backup) → finding with bound evidence.

The exposed-files module already swept the classic list (/.env, /.git,
/backup.zip...); your ffuf pass adds the non-classic paths — do not re-report
the classics it already covered.

## Budget

Wordlist size × hosts adds up fast. Cap yourself: one full pass on the
apex, focused lists on interesting subpaths. 25k-request discovery on a
5000-request budget is how a campaign dies with zero findings.
