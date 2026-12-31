---
name: auth-session
tags: [auth, authentication, session, oauth, oidc, saml, mfa, password-reset, ato, takeover, cookie, token]
---

# Authentication and session security

Authentication bugs end in account takeover - the highest-value class a
program buys. Test with your OWN accounts and attacker-controlled data only
([[bug-bounty-platforms]]); never touch a real user's account. Baseline every
flow in its normal, successful form before you manipulate it ([[methodology]]).

## Session handling

- **Token after auth**: capture the cookie/bearer the login sets. Check the
  flags: `HttpOnly` (else XSS can steal it - see [[xss]]), `Secure`,
  `SameSite`. A session cookie without HttpOnly plus a reflected XSS is an ATO
  chain.
- **Fixation**: does the session id change on login? Record the pre-login id,
  authenticate, compare. Same id after privilege change = fixation.
- **Invalidation**: log out, then replay a pre-logout request with the old
  token (`traffic_replay`). Still 200 = sessions outlive logout. Same test
  after a password change - a changed password that leaves old sessions live
  is a finding.
- **Predictable/forgeable tokens**: structure that encodes the user
  (sequential ids, base64 of the email, a JWT - see the JWT section in
  [[api-security]]). Decode, flip the identity, replay.

## Password reset

The reset flow is where ATO hides:
1. **Token strength**: is the reset token guessable, short, or reused? Request
   two resets, compare the tokens.
2. **Host-header / parameter poisoning**: change the `Host` or an
   `X-Forwarded-Host` on the reset request and see if the emailed link points
   at your host (the token leaks to you). One request, recorded.
3. **No-token confirmation**: can you set a new password by hitting the
   confirm endpoint with just a user id, no token? Try it with a second
   account you own.
4. **Token not bound to the account**: request a reset for account A, use A's
   token to set B's password. The classic cross-account reset.

## OAuth / OIDC / SAML

- **redirect_uri validation**: try an open redirect or a subdomain/path your
  attacker account controls as `redirect_uri`. If the provider sends the
  `code`/token there, you capture the victim's authorization.
- **state parameter**: missing or unchecked `state` = login CSRF; the attacker
  binds the victim's session to the attacker's account (or vice versa).
- **code / token reuse**: replay an authorization code twice; a second success
  is a finding.
- **Account linking**: link via email - can you link an attacker OAuth
  identity to a victim's existing account by claiming their email without
  verification?

## MFA

- **Bypass by flow**: complete step one (password), then call the
  post-MFA endpoint directly, skipping the OTP step. A 200 is the finding.
- **No rate limit on the OTP**: a 6-digit code with unlimited attempts is
  brute-forceable - but respect the program's automation limits; demonstrate
  with a bounded burst, not a flood (safe mode blocks volumetric actions).
- **Backup-code / remember-device** weaknesses: predictable backup codes, or a
  "trust this device" token that works for any account.

## Proof and reporting

Account takeover needs the before/after chain ([[finding-evidence]]): the
victim-side state, the attacker action, and the attacker reading or
controlling the victim account - three bound exchanges. Quote a stable marker
from the victim account you now control. State impact as "full takeover of any
account given <precondition>" and name the precondition honestly.
