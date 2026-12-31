---
name: prototype-pollution
tags: [prototype-pollution, javascript, __proto__, constructor, gadget, client-side, server-side, dom-xss]
---

# Prototype pollution

A JavaScript-specific flaw: attacker-controlled keys (`__proto__`,
`constructor.prototype`) poison `Object.prototype`, so every object inherits
an attacker-set property. Alone it is inert; it becomes impact through a
"gadget" - code that reads the polluted property.

## Find the pollution sink

- **Client-side**: inputs merged into objects - URL query/hash parsed into
  config, `location.hash` into a deep-merge, `JSON.parse` + recursive merge,
  jQuery `$.extend(true, ...)`. Read the JS ([[api-recon]]) for merge/clone
  utilities (`merge`, `extend`, `deepAssign`, `set(obj, path, val)`).
- **Server-side**: JSON bodies deep-merged into options (Express/Lodash
  `merge`, query-string parsers). A request body with `"__proto__":{"k":"v"}`
  that later appears on unrelated objects.

## Confirm pollution

Send a payload and check a fresh, unrelated object inherited the property:
- Client: `?__proto__[zqpp]=polluted` then in the `browser` console-equivalent
  observe `({}).zqpp === "polluted"` (capture via the DOM/screenshot path).
- Server: pollute, then read a response that reflects a default which your
  injected key now overrides. Payload forms: `__proto__`,
  `constructor.prototype`, and the bracket/dotted variants the parser accepts.

## Chain to a gadget (impact)

Pollution with no gadget is a low/best-practice finding. The real report is
the chain:
- **Client**: polluted property read into an HTML sink → DOM XSS
  ([[xss]]); into a script `src`/config → script injection.
- **Server**: polluted option reaching a template (→ SSTI,
  [[ssti-command-injection]]), a spawn/exec option (`shell`, `NODE_OPTIONS`)
  → RCE, or an auth/privilege flag flipped. Prove the downstream effect with a
  safe marker/OOB callback, not a destructive payload.

## Reporting

Bind the request that pollutes and the evidence of the inherited property, and
if chained, the gadget effect ([[finding-evidence]]). Severity follows the
gadget: pollution → RCE/XSS is High/Critical; pollution with no reachable
gadget is Low - report it honestly as "prototype pollution, no exploitable
gadget found" rather than implying impact you did not demonstrate.
