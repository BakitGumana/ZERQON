-- 0008_traffic_rewrites.sql
--
-- Governance D3/D4: operator-authored rewrite rules, applied at REPLAY time
-- (Repeater, the traffic_replay tool). Declarative vocabulary only - no
-- scripting engine, no agent-facing API. Match on host/path/body substring;
-- act on headers, path, body, delay or drop.

CREATE TABLE IF NOT EXISTS engine.traffic_rewrites (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    match_host TEXT NOT NULL DEFAULT '',
    match_path TEXT NOT NULL DEFAULT '',
    match_body TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL CHECK (action IN
               ('set-header','remove-header','rewrite-path','replace-body','delay','drop')),
    header     TEXT NOT NULL DEFAULT '',
    value      TEXT NOT NULL DEFAULT '',
    find       TEXT NOT NULL DEFAULT '',
    replace    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
