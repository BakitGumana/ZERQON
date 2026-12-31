---
name: websocket
tags: [websocket, ws, wss, csws, origin, auth, message-injection, real-time, csrf]
---

# WebSocket security

WebSockets escape a lot of the request/response tooling, so they are
under-tested - authz, origin checks and message handling are the weak spots.
Baseline a normal connection and message exchange first ([[methodology]]).

## Establish and inspect the channel

- Find the endpoint (`ws://`/`wss://`) in the JS ([[api-recon]]). Capture the
  handshake: what authenticates it (cookie, token in the URL, a first-message
  auth), and whether it checks `Origin`.
- Use the `browser` tool / a WS client to connect, enumerate the message
  types, and record normal traffic as the baseline.

## The bug classes

- **Cross-Site WebSocket Hijacking (CSWSH)**: the handshake authenticates by
  cookie alone and does NOT validate `Origin`. An attacker page can open the
  socket in the victim's browser (cookies auto-sent) and read/drive it - the
  WebSocket analogue of CSRF + data theft. Confirm by connecting with a
  foreign/absent `Origin` and a victim-style session and reading authenticated
  data.
- **Missing message-level authz**: the handshake is fine but individual
  messages are not authorized - send a message requesting another user's data
  or a privileged action (IDOR/BFLA over WS → [[api-security]]). The
  cross-user response is the proof.
- **Injection through messages**: message fields reaching SQL/NoSQL/command
  sinks ([[sqli]], [[nosql-injection]]) or rendered into a page (→ [[xss]]).
- **No rate limit / flooding**: message floods are DoS - excluded and blocked
  by safe mode; note a missing limit, do not flood.

## Prove safely

Use your own accounts. For CSWSH, the evidence is reading your own
authenticated data from a connection made with a foreign `Origin` - minimum
proof, no other users' data ([[bug-bounty-platforms]]).

## Reporting

Bind the handshake and the message exchange that proves it, quoting the
telltale response ([[finding-evidence]]). State which check was missing
(origin / message authz / input validation) and the impact (cross-origin data
theft, cross-user access). CSWSH on sensitive data is High.
