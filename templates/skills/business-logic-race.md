---
name: business-logic-race
tags: [business-logic, logic, race, race-condition, toctou, workflow, price, coupon, quantity, concurrency, idempotency]
---

# Business logic and race conditions

Scanners do not find these - they require understanding what the application
is FOR and where its state machine can be cheated. High payout, zero
automation. The method is: model the intended flow, then break an assumption
in it.

## Map the intended flow first

Before testing, write down the happy path as a `record_fact`: the steps, the
state each step assumes, and the value exchanged (money, quota, access,
reputation). The bug is almost always a step that trusts a client-supplied
value or an ordering the server does not enforce.

## Logic flaws - the common shapes

- **Trusting client values**: price, quantity, currency, discount, user id,
  role sent in the request and honored by the server. Set `price=0`,
  `quantity=-1` (negative = refund?), a foreign `currency`, another user's id.
- **Step skipping / forced ordering**: reach the final step (checkout
  confirm, order fulfilment) without the gating step (payment, verification).
  Replay the final request with a fresh session that never did step one.
- **Coupon / voucher abuse**: apply one code N times, stack mutually exclusive
  codes, apply after the discount window, or to items it excludes.
- **Quota / limit bypass**: a "one per account" limit enforced in the UI only,
  or per-session instead of per-user. Signup bonuses, free trials, vote
  counts.
- **Replay of signed/one-time actions**: a "use once" link, token, or
  confirmation that works twice ([[auth-session]] covers the auth-token case).
- **Authorization at the wrong layer**: the action checks "are you logged in"
  but not "is this yours" - that is IDOR/BOLA, hand it to [[api-security]].

## Race conditions (TOCTOU)

A check and the action it guards are not atomic: fire many identical requests
in a tight window and some slip through between the check and the update.

- Classic targets: redeem a gift card / coupon / one-time credit, withdraw or
  transfer a balance, accept an invite, apply a referral, submit a vote - any
  "check remaining, then decrement" flow.
- Method: send the same state-changing request concurrently (a small burst -
  respect the program's rate rules; this is a bounded concurrency test, not a
  flood, and safe mode blocks volumetric abuse). The signal is MORE successes
  than the limit allows: two redemptions of a one-time code, a balance that
  went negative, N accepted invites for a 1-invite link.
- Prove it with the state read AFTER: the duplicated credit, the
  double-spent balance - quote the number.

## Proof and reporting

Logic/race findings live or die on the state differential ([[finding-evidence]]):
the resource/balance/quota BEFORE, the exploit requests, and the resource
AFTER showing the impossible state. Bind all three and quote the concrete
numbers (the $0 charge, the -1 quantity accepted, the balance that doubled).
State impact in business terms: "free goods", "unlimited trial", "fund theft
of $X per race" - that is what sets the severity, not the HTTP mechanics.
