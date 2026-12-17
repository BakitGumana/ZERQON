---
name: ghidra
tags: [ghidra, binary, reverse, decompile, static, native, strings]
---

# Native binary analysis (Ghidra sidecar)

The `ghidra_*` tools drive a headless Ghidra service. They are only present
when the sidecar is running (`docker compose --profile ghidra up`); without
it the tools honestly say "not configured" — no RE happens without the
sidecar, by design.

## Workflow

1. **Upload**: the binary must be in the workspace — copy it into the task
   dir (the `files` tool writes task-dir files; a binary fetched over HTTP
   lands via a recorded exchange + `files`).
2. **Analyze**: `ghidra_analyze` starts headless analysis; it is slow on
   large binaries — poll `ghidra_job` rather than re-submitting.
3. **Survey before reading code**:
   - `ghidra_strings`: interesting literals — URLs, SQL fragments, key
     material, `/dev/` paths, error messages that name subsystems.
   - `ghidra_attack_surface`: exported/entry functions ranked by exposure.
4. **Read selectively**: `ghidra_functions` to locate the handler for the
   surface you care about (the string's xref, the network parser), then
   `ghidra_decompile` on those functions only. Decompiled output is
   verbose; reading everything is how analysis time disappears.

## What to look for

- Command construction near user-controlled input (`system`, `execve`,
  `popen` fragments in strings).
- Hardcoded credentials or keys (strings + their xrefs).
- Format strings (`printf`-family on non-constant arguments).
- unchecked `strcpy`/`sprintf`/`memcpy` with input-derived lengths.

## Reporting

Binary findings follow the same honesty rules: a decompiled suspicion is a
`record_fact` until you can trigger it against the running service and bind
an exchange. "The code looks vulnerable" without a live proof is a lead,
not a finding. Binaries are analyzed, never executed — the sidecar refuses
to run what you upload.
