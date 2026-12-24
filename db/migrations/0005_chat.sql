-- Gap-closure G4.1: the HITL chat stack's persistence. Chat sessions are
-- operator-facing conversations with the engine's chat agent; messages are
-- the transcript the agent re-reads as context on every turn. The plan named
-- this file 0007 but 0005 is the next free number (house rule: sequential).
--
-- workspace_id stays TEXT on purpose: chat sessions may reference a v1
-- workspace (public.workspaces carries TEXT ids) and must survive a
-- workspace delete without cascading - the console renders the name only.

CREATE TABLE IF NOT EXISTS engine.chat_sessions (
	id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	workspace_id TEXT,
	title        TEXT NOT NULL DEFAULT 'New chat',
	created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
	archived     BOOL NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS engine.chat_messages (
	id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	session_id UUID NOT NULL REFERENCES engine.chat_sessions(id) ON DELETE CASCADE,
	role       TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system', 'tool')),
	body       TEXT NOT NULL DEFAULT '',
	tokens     INT NOT NULL DEFAULT 0,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_chat_sessions_recent ON engine.chat_sessions (archived, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_messages_session ON engine.chat_messages (session_id, created_at);
