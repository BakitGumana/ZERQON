---
name: bug-bounty-platforms
tags: [bugbounty, bugcrowd, intigriti, yeswehack, vdp, scope, vrt, p1, safeharbor, disclosure, report]
---

# Cross-platform bug bounty discipline

Bugcrowd, Intigriti, YesWeHack, self-hosted VDPs and private programs each
have their own severity language and rules, but the discipline is the same:
read the brief, stay in scope, prove impact, report cleanly, disclose only
when allowed. This pack is the per-platform map; [[bug-bounty-hackerone]]
covers HackerOne specifically.

## Always first: the brief is the contract

Whatever the platform, the program brief defines in-scope targets,
out-of-scope assets, forbidden actions and excluded weakness classes.
`record_fact` the scope boundary and the exclusions before the first probe.
Out-of-scope testing is the fastest way to get a report rejected and lose
program access - ZERQON's safe mode blocks destructive/volumetric actions,
so keep it on and let scope, not the tool, be your only question.

## Severity language per platform

Claim severity in the program's own system, and claim it honestly - every
program lowers over-claims faster than it raises under-claims:

- **Bugcrowd**: VRT (Vulnerability Rating Taxonomy) → P1-P5. Map the finding
  to the exact VRT entry; P1 is critical (RCE, auth bypass to admin, secrets
  granting that), P4/P5 are low/informational and often unpaid. The VRT entry
  IS the justification - cite it.
- **Intigriti**: CVSS 3.x plus their own severity grid; exceptional impact
  can exceed the base score when chained. State the vector and the chain.
- **YesWeHack**: CVSS 3.x; some programs add a custom grid. Same rule: vector
  first, impact-justified.
- **Self-hosted / VDP**: often no bounty, severity free-form. Still give a
  CVSS vector - it makes the report actionable regardless of the house scale.

## Weakness classes commonly excluded everywhere

Do not spend budget on classes most briefs pre-reject unless the brief
explicitly invites them or you can show real impact: missing security
headers alone, self-XSS, CSRF on non-sensitive or unauthenticated actions,
rate-limiting / brute-force, clickjacking without a sensitive action,
SPF/DKIM/DMARC opinions, verbose error messages, version-disclosure banners,
and best-practice recommendations. Impact converts some of these into valid
findings - a header gap that enables a demonstrated attack is the attack's
report, not a header report.

## The portable report shape

Platforms share the same reproducibility bar:

1. Title: `<weakness> in <asset> → <impact>`.
2. Steps to reproduce: numbered, exact request(s) from the recorded exchange
   (http/proxy TrafficID), copy-pasteable.
3. Proof: the verbatim response line bound as evidence, with the baseline for
   the diff; the full chain for authz bugs ([[finding-evidence]]).
4. Impact in one sentence; a short remediation note.

Report as soon as evidence exists ([[methodology]]) - first valid report
wins on every platform that pays, and a delay turns a valid bug into a
duplicate.

## Private programs and invitations

Private-program scope and existence are themselves confidential. Do not name
the program, its assets, or that you are invited to it outside the platform.
Keep campaign notes to the engine; nothing leaves it.

## Safe harbor and disclosure

Test only in scope, in good faith, with your own accounts and
attacker-controlled data. Take only the minimum proof - no exfiltration,
no pivoting past what demonstrates the bug, no persistence. Everything stays
confidential until the program grants disclosure; coordinated disclosure is
the program's timeline, not yours. When no safe-harbor terms are published,
treat the engagement as unauthorized beyond the literal scope and stop at
the boundary.
