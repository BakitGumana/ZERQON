-- Gap-closure G4.2: the chat agent's http tool captures traffic too, and a
-- chat session is not a task. Relax traffic_index.task_id to nullable - the
-- FK stays (a supplied task id must exist); only NULL becomes legal. Chat
-- exchanges show up on the Traffic page with an empty task column.

ALTER TABLE engine.traffic_index ALTER COLUMN task_id DROP NOT NULL;

ALTER TABLE engine.traffic_index DROP CONSTRAINT traffic_index_task_id_fkey;
ALTER TABLE engine.traffic_index
	ADD CONSTRAINT traffic_index_task_id_fkey
	FOREIGN KEY (task_id) REFERENCES engine.tasks(id) ON DELETE CASCADE;
