---
name: ssti-command-injection
tags: [ssti, template-injection, command-injection, rce, jinja, twig, freemarker, os-command, argument-injection]
---

# Template & command injection

Both end in server-side code or command execution - the top of the impact
scale. Baseline first ([[methodology]]): a benign value, then a probe that
would behave differently ONLY if the sink evaluates it.

## SSTI - find the engine, then the sandbox edge

1. **Detect**: send a math probe the template would evaluate - `${7*7}`,
   `{{7*7}}`, `#{7*7}`, `<%= 7*7 %>`. A reflected `49` (not the literal
   string) means server-side evaluation. Try each syntax; the one that
   computes names the engine family.
2. **Fingerprint**: narrow with engine-specific probes (`{{7*'7'}}` →
   `7777777` Jinja2, `7777777`→ Twig differs). Read the error messages - they
   often name the engine.
3. **Escalate carefully**: template engines expose object/class traversal to
   reach OS exec (Jinja2 `__class__.__mro__` → `subprocess`, Freemarker
   `freemarker.template.utility.Execute`). Prove RCE with a SAFE, bounded
   command: `id`, `whoami`, or an out-of-band DNS/HTTP callback carrying a
   unique token - never a destructive or persistent command (safe mode blocks
   destructive actions; keep it on).

## Command injection

- **Sinks**: any value that reaches a shell - ping/traceroute tools, PDF/image
  converters (ImageMagick, ffmpeg), filename handling, archive extraction,
  git/curl wrappers.
- **Probes to context**: separators (`;`, `&&`, `|`, `` ` ``, `$(...)`),
  newline (`%0a`), and argument injection (`-` leading values that become
  flags, e.g. `--output`). Blind cases: time delay (`sleep 5` vs a `sleep 0`
  control - see the timing rule in [[methodology]]) or an OOB callback.
- **Proof**: command output reflected (the `id`/`whoami` line) or the OOB hit
  with your token. Bind the request and quote the output verbatim
  ([[finding-evidence]]).

## Blind and out-of-band

When nothing reflects, OOB is the proof: a payload that triggers a DNS or HTTP
lookup to a unique, attacker-controlled token. The callback log entry, with
the token tying it to your request, is the evidence. State the technique and
that extraction was limited to proof.

## Reporting

RCE/SSTI is Critical when it runs arbitrary code on the server. Claim it only
with executed-command proof, not just a `49` reflection (that is "SSTI,
evaluation confirmed, RCE not demonstrated" - still valuable, but scored
lower). Name the engine, the exact payload, and the single command you ran.
