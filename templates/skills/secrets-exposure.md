---
name: secrets-exposure
tags: [secrets, exposure, git, env, backup, apikey, token, dotfiles, source-leak, dork, js]
---

# Exposed secrets and source leaks

Secrets leak from files the server should never serve and from code it serves
to everyone. The find is cheap; the discipline is proving the key is LIVE
without abusing it, and never exfiltrating more than the one line that proves
it ([[bug-bounty-platforms]] safe-harbor rules).

## Where secrets hide

1. **Exposed VCS / dotfiles**: `/.git/config`, `/.git/HEAD`,
   `/.git/logs/HEAD`, `/.svn/entries`, `/.hg/`. A readable `/.git/` means the
   whole history is reconstructable - but DO NOT dump the repo; fetch
   `/.git/config` and one object to prove exposure, then stop.
2. **Env and config**: `/.env`, `/.env.local`, `/config.php.bak`,
   `/wp-config.php~`, `/appsettings.json`, `/.aws/credentials`,
   `/docker-compose.yml`. Editor/backup suffixes (`~`, `.bak`, `.old`, `.swp`,
   `.save`) and copy names (`index.php.1`).
3. **Backups and archives**: `/backup.zip`, `/db.sql`, `/dump.sql`,
   `/<domain>.tar.gz`, `/site.bak`. Content-discovery ([[content-discovery]])
   finds these; a 200 with a non-HTML body is the lead.
4. **Secrets in served JS**: API keys, tokens, internal URLs, cloud bucket
   names baked into front-end bundles. Read them where [[api-recon]] already
   harvested the JS; `traffic_search` the bundles for `api_key`, `secret`,
   `token`, `AKIA`, `AIza`, `-----BEGIN`, `xox` (Slack), `ghp_` (GitHub).
5. **Error pages / debug mode**: stack traces, `phpinfo()`, debug endpoints,
   `/actuator/env`, `/actuator/heapdump`, Django debug pages - they spill
   config, paths and sometimes credentials.

## Classify the secret before claiming impact

Not every string is a live secret. Decide which it is:
- **Live credential** (cloud key, DB creds, private key, session-granting
  token): high impact - but confirm it is active with the MINIMUM read, not
  by using it. For a cloud key, a single read-only identity call (e.g. "who am
  I") proves validity without touching data; record that one call and stop.
  Do not enumerate, list, or download anything the key can reach.
- **Public/publishable key** (a client-side token meant to be public, a
  Google Maps browser key): usually NOT a finding unless it has unexpected
  scope. Say so honestly rather than inflating it.
- **Test/placeholder** (`example`, `changeme`, `sk_test_...`): not a finding.

## Prove without abusing

The evidence is the exposure, not the exploitation ([[finding-evidence]]):
- Bind the exchange that returned the file/secret and quote the exact line
  (redact the middle of the live secret in the report text, but the checker
  matches the bound quote against the fresh response - keep a stable,
  non-rotating marker in the quote).
- For a live key, the proof is the one validity check's response, bound and
  quoted - never a data dump.
- Report scope precisely: what the secret grants, confirmed by that single
  check, and what you deliberately did NOT do with it.

## Conduct

Rotate-and-forget is the program's job, not yours. Do not store the secret
beyond the engagement notes, do not pivot with it, and flag it as urgent in
the report so they can rotate fast. Exfiltration beyond proof is the line that
turns an authorized test into abuse - stop at proof.
