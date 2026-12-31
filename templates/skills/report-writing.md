---
name: report-writing
tags: [report, writing, reproduction, impact, remediation, triage, poc, deliverable]
---

# Writing the finding report

The report is the deliverable - a bug the triager cannot reproduce gets closed
regardless of how real it is. Write for someone who has never seen the target
and will paste your steps verbatim. This is the generic template; program
specifics are in [[bug-bounty-hackerone]] and [[bug-bounty-platforms]].

## The shape

1. **Title**: `<weakness> in <asset/endpoint> leads to <impact>`. Specific,
   not "XSS found".
2. **Summary**: one paragraph - what the bug is, where, and why it matters.
3. **Severity**: the CVSS vector and one-line justification ([[severity-cvss]]).
4. **Steps to reproduce**: numbered, copy-pasteable, complete. Exact URL,
   method, the headers that matter, the body. Take them from the RECORDED
   exchange (the http/proxy TrafficID) - never paraphrase a request from
   memory ([[finding-evidence]]).
5. **Proof**: the verbatim response line that proves it, with the baseline so
   the diff is obvious. Authz/logic bugs need the full chain (victim state →
   attacker action → attacker result) - all exchanges bound.
6. **Impact**: one sentence on what an attacker gains, in the business's terms.
7. **Remediation**: a short, concrete suggestion - it speeds triage even
   though the fix is the program's call.

## What makes a report get paid fast

- **Reproducible in one read**: a triager should not have to ask a single
  question. If a step needs a specific account, state which account.
- **Minimal**: the shortest path that proves it. Strip exploratory noise.
- **Honest about preconditions**: "requires an authenticated low-priv user"
  stated up front builds trust; hidden, it gets your report downgraded.
- **Impact-led**: lead with what it lets an attacker do, then how.

## What sinks a report

- Scanner output as proof ("nuclei flagged it") with no reproduced exchange.
- A payload reflected but not executed claimed as XSS; a version banner
  claimed as a CVE ([[cve-triage]]). Claim what you demonstrated.
- Over-claimed severity the evidence does not support.
- Steps that only work in your session (a session-bound token in the "repro")
  - choose a stable marker so retest reproduces it.

## Before you submit

Re-read your own steps as if you were the triager with a fresh account. Can
you reproduce it from the text alone? If not, fix the report, not just the
finding.
