---
name: codeaudit
tags: [sast, code, source, audit, whitebox, sink, sast]
---

# White-box source audit

When the run carries source (`--dir` or `--git` put it in `/task`), read the
code before you probe. The exploiter's `sast` tool runs semgrep; your own
reading finds what patterns miss.

## Read attacker-first

Start where attacker input enters, not where the app starts:

- Route/controller files: every place a request parameter is read.
- Deserialization, file operations, SQL/string query builders, shell/exec,
  template rendering, redirect targets, crypto verification flags.
- Auth middleware vs the routes that SKIP it (an allowlist of "public"
  routes is the highest-value file in the codebase).

## Sink triage

For each sink, trace the parameter backwards: sanitized? validated against
an allowlist? type-cast? A sink with direct parameter flow is a finding
candidate — build the PoC request against the live target with the `http`
tool and capture the proof.

## Using the tools

- `sast` with `--config auto --json /task/` gives a baseline sweep; feed the
  flagged files into your own reading rather than trusting the rule set.
- `files` tool reads task-dir files; `grep`-style reading is on you — read
  the interesting files fully, not line fragments.
- Findings from code still need LIVE proof: the report requires a captured
  exchange (`bind_finding_traffic`) or an explicitly-labeled white-box note.
  A code path you cannot trigger on the target is a `record_fact`, not a
  finding.

## Patch-diff variant

If the run carries a diff (`--diff-base`), read ONLY the changed lines:
security fixes point at the vulnerability that existed before the patch.
The old code plus the fix tells you the trigger; verify it still works on
the unpatched target and report with the diff line as context.
