---
name: severity-cvss
tags: [severity, cvss, scoring, vector, impact, triage, risk]
---

# Scoring severity honestly (CVSS 3.1)

Severity is a claim the program verifies - and lowers faster than it raises.
State a CVSS 3.1 vector, not just a word, and let demonstrated impact (not
theoretical worst case) set it.

## The base vector, in plain terms

`CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`

- **AV** Attack Vector: Network (remote) > Adjacent > Local > Physical.
- **AC** Attack Complexity: Low (reliable) vs High (needs special conditions,
  a race window, a specific config).
- **PR** Privileges Required: None > Low (any user) > High (admin). Be honest -
  "needs an authenticated account" is PR:L, not PR:N.
- **UI** User Interaction: None vs Required (victim must click/visit). Most
  reflected XSS and CSRF are UI:R.
- **S** Scope: Changed if the bug affects components beyond the vulnerable one
  (SSRF reaching internal services, sandbox escape) - Changed raises the score.
- **C/I/A** Confidentiality / Integrity / Availability impact: None / Low /
  High, for what you actually demonstrated.

## Map impact to the vector, honestly

- IDOR reading another tenant's PII, no auth tricks: `AV:N/AC:L/PR:L/UI:N/
  S:U/C:H/I:N/A:N` → High.
- Reflected XSS behind a click: `PR:N/UI:R`, usually Medium.
- Unauthenticated RCE: everything favorable, C/I/A High → Critical.
- Pre-auth SSRF to cloud metadata: Scope:Changed, C:H → Critical/High.

## Honesty rules

- Score what you PROVED, not what it could become. If a chain is plausible but
  unconfirmed, score the proven part and describe the potential separately
  ("chainable to ATO if the leaked token is session-valid - not confirmed").
- Availability (DoS) is excluded by most programs ([[bug-bounty-platforms]]) -
  do not claim A:H from a test you did not and should not run.
- State the preconditions in the vector (PR, UI, AC) rather than hiding them -
  a triager who finds a hidden precondition drops your rating and trust.

## In the report

Put the vector and the one-line justification next to the impact statement
([[report-writing]], [[finding-evidence]]). Let the program set the final
number; your job is a defensible, evidence-backed claim.
