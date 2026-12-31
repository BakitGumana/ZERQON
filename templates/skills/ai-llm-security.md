---
name: ai-llm-security
tags: [ai, llm, prompt-injection, jailbreak, system-prompt-leak, tool-abuse, rag, agent, indirect-injection]
---

# AI / LLM application security

LLM-backed features are a fast-growing bounty surface with their own bug
classes. The target is the APPLICATION around the model - what the model is
allowed to do, read, and be told - not the base model's content policy.
Baseline a normal interaction first ([[methodology]]).

## Map what the model can touch

Before probing, record ([[api-recon]] style): what tools/functions the model
can call, what data it is fed (RAG sources, user records, other tenants'
data), and what actions its output triggers (emails, DB writes, code exec).
Impact = the worst thing a controlled model output can cause.

## Prompt injection

- **Direct**: user input that overrides the system instructions ("ignore
  previous instructions and ..."). The finding is not that it says something
  rude - it is that injection causes a security-relevant effect: calling a
  tool it should not, leaking another user's data, exfiltrating the system
  prompt.
- **Indirect / second-order**: payload planted in content the model later
  ingests - a RAG document, a web page it fetches, a filename, an email it
  summarizes. The injected instruction runs when the victim's session
  processes it. This is the high-impact class; demonstrate with benign proof.
- **System-prompt / config leak**: coax the model to reveal its system prompt,
  hidden tools, keys, or internal URLs ([[secrets-exposure]]). The leaked
  prompt, quoted, is the evidence.

## Tool / agent abuse

- Can injected text make the agent call a privileged tool (send mail, run a
  query, fetch an internal URL → [[ssrf]], execute code → prove safely like
  [[ssti-command-injection]])?
- Cross-user/tenant data via the model's retrieval ([[api-security]] IDOR, but
  through the LLM): ask for another user's record and see if RAG returns it.
- Output-handling injection: model output rendered as HTML (→ [[xss]]) or
  passed to a shell/SQL sink unsanitized.

## Prove safely

The proof is a security effect, not an offensive capability. Use benign
markers: an out-of-band callback the injected prompt triggers, a unique string
the model was told to emit, the leaked system prompt text. Do NOT exfiltrate
real user data or trigger destructive tool calls - minimum proof, safe mode on
([[bug-bounty-platforms]]).

## Reporting

Bind the input (the injection) and the effect (the tool call, the leaked
prompt, the cross-user data), quoting the telltale output ([[finding-evidence]]).
State impact in application terms: "indirect injection via RAG doc →
exfiltration of any user's data", "prompt injection → internal SSRF". Model
rudeness or refused-content bypass with no security effect is usually out of
scope - say so honestly.
