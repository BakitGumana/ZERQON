# Phase 6 — Platform

Phase 6 adds the platform services around the engine (plan section 8): the
identity layer, secrets at rest, and notifications.

## What landed

| Deliverable | Location |
|---|---|
| One-time `/setup` token → first admin (completion-checked before the token) | `internal/auth/auth.go` |
| bcrypt passwords (10-char minimum), HS256 JWT sessions (24h) | `internal/auth/auth.go` |
| Login rate limit: 10/min/IP, buckets independent per IP | `internal/auth/auth.go` |
| AES-256-GCM secrets at rest in `engine.secrets`, key in `keys/secret.key` (0600) | `internal/auth/secrets.go` |
| Startup refuses when sealed data cannot be opened by the present key | `NewSecretsStore` |
| PostgreSQL user store (`engine.users`) | `internal/auth/postgres.go` |
| Notification channels: webhook (secret header) + delivery log with outcomes | `internal/notify` |

## Auth shape (locked decision #3)

- First start arms a one-time setup token; `Setup` creates the single admin
  and spends the token. Once a user exists, NO token can create another —
  the completion check runs before the token comparison.
- Login failures are indistinguishable (no user enumeration) and rate
  limited per IP; the limiter's buckets never share state across IPs.
- Session JWTs are HMAC-signed; a token signed under a different secret,
  an expired token, or a tampered payload all fail closed.
- Secrets are sealed with a fresh AES-GCM nonce per write; a store opened
  with the wrong key refuses startup (`ErrSealedWithoutKey`) rather than
  silently returning garbage.

## Verification

```sh
go test -race ./internal/auth ./internal/notify
ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
  go test -tags postgres ./internal/auth
```

The secrets integration test proves the round-trip AND that a store opened
with a foreign key refuses to start while the correct key still opens it.

## Deliberately deferred

Roles/invites (locked decision: roles later), password-reset script, chat
bridge (Telegram), ScopeSentry ingest, S3 archives + archive integrity CLI,
async DNS/HTTP enrichment, categories/templates UI wiring.
