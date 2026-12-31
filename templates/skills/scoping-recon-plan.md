---
name: scoping-recon-plan
tags: [scope, recon, planning, attack-surface, prioritization, methodology, kickoff, coverage]
---

# Opening a target: scope, surface, plan

How a campaign starts decides whether it finds anything. Spend the first
budget on understanding the target and the rules, not on firing payloads.

## 1. Lock the scope (before any probe)

Read the program brief and `record_fact` the boundary ([[bug-bounty-hackerone]],
[[bug-bounty-platforms]]): in-scope assets, out-of-scope assets, excluded
weakness classes, and rules of engagement (rate limits, required test
accounts, forbidden actions). Out-of-scope testing is wasted budget and a
program risk. Everything after this stays inside that boundary.

## 2. Build the attack-surface map

Breadth before depth - enumerate, then prioritize:
- Hosts/subdomains: [[subdomain-recon]] (one enumeration pass per campaign).
- Content & endpoints: [[content-discovery]] and [[api-recon]] (routes, JS
  bundles, specs, GraphQL).
- Tech fingerprint: frameworks, versions, cloud providers, WAF - this tells
  you which vuln packs matter (a Node stack → [[prototype-pollution]]; XML
  anywhere → [[xxe]]; an LLM feature → [[ai-llm-security]]).
Record the map as facts so later workers and the planner see it.

## 3. Prioritize by impact-per-effort

Rank the surface, do not test it uniformly:
- **Authenticated, state-changing, data-rich** endpoints first - that is where
  IDOR/BOLA ([[api-security]]), auth/ATO ([[auth-session]]) and business logic
  ([[business-logic-race]]) pay.
- New/soft origins (dev., staging., admin.) over the hardened main app.
- Match each surface area to its pack; load it with `load_skill` when you
  reach that area.

## 4. Plan the passes, track coverage

- One recon pass, then deliberate testing - re-running enumeration every
  intent burns budget and the stagnation gate flags it.
- Track every area touched with the coverage tool ([[methodology]]). The final
  report must state what was NOT tested - an honest gap list is part of the
  deliverable.

## 5. Report as you go

File each finding the moment evidence exists ([[finding-evidence]],
[[report-writing]]) - do not batch to the end. On a bounty platform a delay is
how a valid bug becomes a duplicate.
