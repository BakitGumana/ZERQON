---
name: browser-exploitation
tags: [browser, xss, csrf, clickjacking, dom, frontend, javascript]
---

# Browser exploitation playbook

The `browser` tool drives a real headless Chrome. Actions: navigate,
content, eval, click, fill, screenshot. Each call is a fresh tab — state
does not persist between calls; replay login flows within one call chain
when needed.

## DOM XSS hunting

1. Read rendered content (`content`) — what the crawler saw as static HTML
   may be a JS shell. Source maps and bundle mining (scraper) name the sinks.
2. Probe sinks: URL params flowing into `innerHTML`, `eval`,
   `document.write`, `location`, jQuery `.html()`. Use `eval` to inspect:
   `document.documentElement.innerHTML.indexOf('<marker>')` after navigating
   with the marker in the parameter.
3. Prove execution: a marker that lands in the DOM as a TAG (not text) is
   the finding — `eval` returning a node count or the marker's parsed form
   is the evidence.

## Auth-flow and CSRF checks

- `fill` + `click` walk login forms; screenshots are the evidence of where
  a flow lands.
- CSRF: a form missing a token field, replayable cross-origin. Prove by
  replaying the state-changing request WITHOUT the token via http (the
  browser shows the form, http proves the server accepts tokenless writes).
- Clickjacking: no `X-Frame-Options`/`frame-ancestors` on a state-changing
  page + the action works framed. Screenshot the framed page as evidence.

## Client-side storage

`eval` reads `localStorage`/`sessionStorage` — tokens and PII in web storage
are findings when pages with XSS surface share the origin.

## Honesty

A payload reflected into HTML is SUSPECTED. Execution inside the browser
(eval sees it in the DOM as markup, not text) is the upgrade to proven.
Screenshots for the report; they land in the task dir.
