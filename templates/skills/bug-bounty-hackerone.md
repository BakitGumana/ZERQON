---
name: bug-bounty-hackerone
tags: [bugbounty, hackerone, h1, scope, vdp, disclosure, cvss, triage, report, duplicate]
---

# HackerOne program discipline

A HackerOne report is judged by the program's triage team, not by you. The
verdict, severity and bounty are theirs. Your job is to hand them a report
they can reproduce in one read and act on without a single round-trip.

## Read the policy before the first request

Every H1 program has a structured scope and a policy page. Treat both as the
rules of engagement - record the parts that gate testing as facts before you
touch the target:

1. **In-scope assets**: the exact domains, wildcards, apps, API hosts and
   source repos listed as eligible. A wildcard (`*.example.com`) includes
   subdomains ONLY if the policy says so - some exclude specific hosts inside
   their own wildcard.
2. **Out of scope**: enumerate these into a `record_fact` and never send a
   probe at them. Common exclusions: third-party SaaS the program only rents
   (status pages, support portals), marketing CMS, anything on a different
   registrable domain.
3. **Excluded weakness types**: most programs reject self-XSS, missing
   security headers with no demonstrated impact, CSRF on unauthenticated or
   logout endpoints, rate-limiting, clickjacking without a sensitive action,
   SPF/DMARC reports, and best-practice opinions. Do not spend budget on a
   class the policy pre-rejects.
4. **Rules of engagement**: automated-scanning limits, request-rate caps,
   required test accounts, the no-PII rule (use your own accounts and
   attacker-controlled data only), and whether social engineering / DoS are
   forbidden (they almost always are - ZERQON's safe mode already blocks
   destructive and volumetric actions; keep it on).

If any of these is unclear, the correct action is to narrow, not to guess.
Out-of-scope testing gets a report closed as N/A and can cost program access.

## Eligibility gate before you report

Before writing a report, confirm all of:
- The asset is in scope at the time of testing.
- The weakness class is not on the exclusion list.
- You have impact a triager can see, not a theoretical risk.
- You did not need another user's real data to prove it.

A finding that fails any of these is not a HackerOne submission - keep it in
the campaign notes, do not file it.

## Severity: speak CVSS, claim honestly

H1 uses CVSS 3.x for severity. State the vector, not just the word. The
program lowers claims above their evidence faster than it raises them, so
map impact to the vector honestly: an IDOR that reads another tenant's PII
is High/Critical on confidentiality; a reflected XSS behind a click is
Medium. Let the demonstrated impact set the score, and say what would raise
it (e.g. "chainable to ATO if the leaked token is session-valid - not yet
confirmed").

## The report shape triage wants

Write the finding detail in this order - it mirrors what the triager fills
in:

1. **Title**: `<weakness> in <asset/endpoint> leads to <impact>`.
2. **Summary**: one paragraph - what, where, impact.
3. **Steps to reproduce**: numbered, copy-pasteable. Exact URL, method,
   headers that matter, body. Use the recorded exchange (the http/proxy
   TrafficID) as the source of truth - never paraphrase a request from
   memory.
4. **Proof**: the verbatim response line that proves it (bound via
   `bind_finding_traffic`), plus the baseline so the diff is obvious. For
   authz bugs, the three-exchange chain (see [[api-security]] and
   [[finding-evidence]]): victim record, attacker request, attacker's
   successful read.
5. **Impact**: one sentence on what an attacker gains.
6. **Remediation**: a short, concrete suggestion - it speeds triage even
   though the fix is the program's call.

## Duplicates and collision

H1 rewards first valid report. You cannot see others' reports, so reduce
collision by going deeper than a scanner default: a unique endpoint, a
chained impact, a non-obvious parameter. Report as soon as evidence exists
([[methodology]]) - do not batch findings to the end of a campaign; a
day's delay is how a valid bug becomes a duplicate.

## Disclosure and conduct

Everything stays confidential unless the program grants disclosure. Do not
publish, tweet, or add a write-up anywhere until H1 marks it disclosed.
Operate under the program's safe-harbor terms: in scope, good faith, no data
exfiltration beyond proof, stop at the minimum needed to demonstrate.
