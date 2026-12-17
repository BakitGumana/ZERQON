---
name: methodology
tags: [methodology, exploitation, baseline, chain, evidence]
---

# Exploitation methodology

## The one rule: baseline before payload

A response is only evidence when compared against what "normal" looks like.
Before any payload:

1. Capture the normal response for the exact request you are about to modify
   (same method, same path, same parameters with benign values).
2. Send the payload.
3. Compare: status, length, content, timing, cookies. The DIFF is the
   finding; the payload response alone proves nothing.

Time-based payloads need a control too: baseline → payload (SLEEP(N)) →
control (SLEEP(0)). Confirmed only if payload is slower by ~N AND control is
fast. Say "inconclusive" when timing is noisy.

## Chain from low to high

Impact chains start cheap: enumerate (dir_fuzz, sub_enum) → probe (vuln_scan)
→ verify hands-on (http, proxy replays, browser). Each stage's output feeds
the next. A reflected value becomes stored, a stored becomes an admin
session, a session becomes a full account takeover — report the whole chain.

## Evidence discipline

- One tool call answers one question. If you cannot say what question a call
  answers, do not make it.
- report_finding as soon as evidence exists; do not batch claims to the end.
- Inconclusive is a result. Say it plainly and move on.

## Coverage discipline

Track every area you touched with the coverage tool. The final summary must
say what was NOT tested — an honest gap list is part of the report, not an
admission of failure.
