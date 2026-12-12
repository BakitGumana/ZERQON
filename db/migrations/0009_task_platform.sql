-- 0009_task_platform.sql
--
-- Governance F: the engagement layer. Categories label tasks, templates
-- prefill them (goal/mode/metadata), relations tie engagements together
-- (child-of / follow-up / related). The labels live in a side table so the
-- engine's task schema and graph service stay untouched.

ALTER TABLE engine.task_templates
    ADD COLUMN IF NOT EXISTS skills TEXT[] NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS engine.task_labels (
    task_id     UUID PRIMARY KEY REFERENCES engine.tasks(id) ON DELETE CASCADE,
    category_id UUID REFERENCES engine.task_categories(id) ON DELETE SET NULL,
    template_id UUID REFERENCES engine.task_templates(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_engine_task_labels_cat ON engine.task_labels (category_id);

-- Case-insensitive names: the stores' upserts use ON CONFLICT (lower(name)).
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_task_categories_lower ON engine.task_categories (lower(name));
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_task_templates_lower ON engine.task_templates (lower(name));
