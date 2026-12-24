-- 0013_exploration_fact_origin.sql
--
-- The async enrichment pass writes task-level facts (created_by "tool:%")
-- through RecordFact with no intent id. The write path now attaches such
-- facts to the task's root "Task started" goal node with a "yields" edge,
-- and the worker passes the discovering intent id so new enrichment facts
-- link straight to that intent. Backfill existing graphs: any tool fact
-- with no incoming edge gets a "yields" edge from the task's root goal.

INSERT INTO engine.exploration_edges (task_id, src, dst, edge)
SELECT f.task_id, root.id, f.id, 'yields'
FROM engine.exploration_nodes f
JOIN LATERAL (
    SELECT r.id
    FROM engine.exploration_nodes r
    WHERE r.task_id = f.task_id
      AND r.kind = 'goal'
      AND COALESCE(r.created_by, '') = 'engine'
    ORDER BY r.created_at ASC, r.id ASC
    LIMIT 1
) root ON TRUE
WHERE f.kind = 'fact'
  AND COALESCE(f.created_by, '') LIKE 'tool:%'
  AND NOT EXISTS (
      SELECT 1 FROM engine.exploration_edges e
      WHERE e.task_id = f.task_id AND e.dst = f.id
  )
ON CONFLICT (task_id, src, dst, edge) DO NOTHING;
