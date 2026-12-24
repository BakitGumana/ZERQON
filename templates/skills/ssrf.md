---
name: ssrf-playbook
tags: [ssrf, callback, oob, redirect, internal, url]
---

# SSRF playbook

## Where URL input hides

Check every parameter that references a location: `url=`, `next=`, `fetch=`,
`image=`, `webhook=`, `feed=`, document imports, PDF generators, import-by-URL
features. HTML comments and JS bundles (from the scraper's JS mining) often
name internal endpoints the crawler never sees.

## Escalation ladder

1. **External callback**: point the parameter at the run's OOB canary URL.
   A callback landing = the server fetches attacker-controlled URLs. This
   alone is a finding (target makes blind outbound requests).
2. **Redirect bypass**: if a scheme/host filter blocks the canary directly,
   try redirect chains - an allowlisted redirector you control, `//evil`,
   `http:evil`, decimal/octal IP encodings.
3. **Internal read**: once blind fetch is proven, read internal-only
   endpoints through the SSRF (cloud metadata `169.254.169.254`, admin
   panels on localhost, internal APIs named in JS). Response-body proof or
   timing differential is the evidence.
4. **gopher/dict/file**: scheme handling varies; try `file:///etc/passwd`
   for full-read SSRF (report separately if it works).

## Evidence

- OOB callbacks arrive as OUT-OF-BAND observation messages - cite the
  canary id and timing.
- For internal reads, capture the fetched content or a length/timing diff
  vs a deliberately-failing internal URL.
- Redirect hops: the http tool records each hop - a 302 from an allowlisted
  URL to an internal one is the bypass proof.

## Reporting

State which internal resources were reachable and what a worst-case
attacker gains (metadata credentials, internal admin). SUSPECTED until the
diff is reproduced.
