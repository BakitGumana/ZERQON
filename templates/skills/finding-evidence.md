---
name: finding-evidence
tags: [evidence, proof, quote, bind, poe, retest, report, verified]
---

# Evidence discipline

A finding without bound proof stays suspected forever - the program decides
verdicts, and it only upgrades what you prove. This is the workflow.

## The chain, in order

1. **Capture**: every probe goes through a tool that records - `http`,
   `proxy`, `traffic_replay`. Never write a finding from memory or from
   another tool's stdout summary; you need the recorded exchange.
2. **Bind**: `bind_finding_traffic` with the finding's id, the exchange's
   traffic id, and a VERBATIM quote from the response - a line the response
   body actually contains (the checker decodes gzip/deflate, then matches
   your quote after whitespace normalization). Wrong quote = stored
   unverified.
3. **Strengthen**: one exchange is a signal. Three is a chain: the baseline
   request, the exploit request, and the post-exploit read (data you should
   not have, config that changed, object that appeared). Bind all three.
4. **Level the proof**: timing/noise (weakest) → structural manipulation →
   extracted data → full impact. Say which level you are claiming in the
   note; the verifier holds claims above their evidence.

## What NOT to do

- Never edit a verdict, severity floor, or another worker's finding - the
  program owns them. Your levers are the evidence rows and the report text.
- Never claim "confirmed" because a scanner said so (nuclei, httpx). Scan
  output is a LEAD: reproduce it yourself, then bind your own exchange.
- Never report from a code path you could not trigger (codeaudit skill
  covers the white-box exception and its labeling).

## The report text

The detail field is read by the operator and the retest loop. State: what
was sent (the exact request shape), what came back (the quote), why it
matters (impact in one sentence), and what would make it false.

## Retest

Findings get re-run later (`zerqon retest`, the console button, the retest
MCP tool): the bound request is re-sent and the bound quote is re-checked
against the FRESH response. Keep that in mind when you choose the quote -
it must be stable enough to re-appear on reproduction (a marker string,
not a session-bound token).
