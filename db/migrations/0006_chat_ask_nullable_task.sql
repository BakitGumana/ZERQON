-- Gap-closure G4.2: chat tool calls can hit ask rules too, and a chat
-- session is not a task. Relax intercept_pending.task_id to nullable - the
-- FK stays (a supplied task id must exist); only NULL becomes legal. The
-- engine's own asks always carry a real task id and are unaffected.

ALTER TABLE engine.intercept_pending ALTER COLUMN task_id DROP NOT NULL;

ALTER TABLE engine.intercept_pending DROP CONSTRAINT intercept_pending_task_id_fkey;
ALTER TABLE engine.intercept_pending
	ADD CONSTRAINT intercept_pending_task_id_fkey
	FOREIGN KEY (task_id) REFERENCES engine.tasks(id) ON DELETE CASCADE;
