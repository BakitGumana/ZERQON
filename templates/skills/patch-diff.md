---
name: patch-diff
tags: [patch, diff, git, cve, regression, whitebox, exploit]
---

# Recovering a vulnerability from a patch

A vendor patch is a map of the bug. When the run carries `--diff-base` (a
git range or previous version), the fixed code is next to the vulnerable
code.

## Read the diff like an attacker

Only changed lines matter. For each hunk ask:

- What did the fix ADD? (a validation, an allowlist, a parameterized query,
  an encoding, an authorization check) — that names the missing control.
- What did it REMOVE or REORDER? (a length check, an early return) — that
  names the bypass.
- What does the test change assert? Security-fix tests describe the exact
  exploit primitive in their fixtures.

## Classify fast

- Added `htmlspecialchars|innerText|DOMPurify` → stored/reflected XSS.
- Added `prepare(`, `bind_param`, an ORM call → SQLi.
- Added `realpath|basename` checks or an allowlist → path traversal / LFI.
- Added a role/ownership check in a controller → IDOR/BFLA.
- Added `json.loads` bounds, type checks → deserialization.
- Added an origin/redirect allowlist → open redirect, OAuth redirector.

## Verify on the target

The bug is the OLD code. If the target still runs the pre-fix version,
build the trigger from the diff and prove it with a recorded exchange. If
the target is already patched, the diff still earns a `record_fact`
(potential regression window) — and any OTHER host running the old version
inherits the finding.

## Reporting

Findings recovered from patches get three context lines in the detail:
the vulnerable construct (old code), the fix (new code), and the live PoC
exchange. `bind_finding_traffic` with a verbatim quote from the PoC.
