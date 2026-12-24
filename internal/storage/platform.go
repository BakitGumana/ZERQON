package storage

// The task-platform store (governance F): categories, templates, relations
// and per-task labels. The engine's task rows stay untouched - labels live
// in a side table (0009), so the graph service and the campaign runtime are
// unaware of the engagement layer.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Category is one engagement label.
type Category struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Color     string    `json:"color,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Template prefills a task: goal, mode, and the skills the briefing names.
type Template struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Goal        string    `json:"goal,omitempty"`
	Mode        string    `json:"mode,omitempty"`
	Skills      []string  `json:"skills,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

// TaskRelation ties two engagements together.
type TaskRelation struct {
	TaskID        string `json:"task_id"`
	RelatedTaskID string `json:"related_task_id"`
	Relation      string `json:"relation"` // child-of | follow-up | related
}

// TaskLabels attaches category + template to a task.
type TaskLabels struct {
	TaskID     string `json:"task_id"`
	CategoryID string `json:"category_id,omitempty"`
	TemplateID string `json:"template_id,omitempty"`
}

// TaskPlatformStore is the engagement layer's repository.
type TaskPlatformStore interface {
	// categories
	ListCategories(ctx context.Context) ([]Category, error)
	CreateCategory(ctx context.Context, name, color string) (*Category, error)
	DeleteCategory(ctx context.Context, id string) error
	// templates
	ListTemplates(ctx context.Context) ([]Template, error)
	GetTemplate(ctx context.Context, id string) (*Template, error)
	CreateTemplate(ctx context.Context, t *Template) (*Template, error)
	UpdateTemplate(ctx context.Context, id string, t *Template) error
	DeleteTemplate(ctx context.Context, id string) error
	// labels (category/template per task)
	SetTaskLabels(ctx context.Context, taskID string, categoryID, templateID string) error
	TaskLabels(ctx context.Context, taskID string) (*TaskLabels, error)
	// relations
	AddTaskRelation(ctx context.Context, taskID, relatedID, relation string) error
	ListTaskRelations(ctx context.Context, taskID string) ([]TaskRelation, error)
	DeleteTaskRelation(ctx context.Context, taskID, relatedID, relation string) error
}

// ErrPlatformNotFound is returned by updates/deletes on missing rows.
var ErrPlatformNotFound = errors.New("storage: row not found")

func validateRelation(relation string) string {
	r := strings.ToLower(strings.TrimSpace(relation))
	switch r {
	case "child-of", "follow-up":
		return r
	default:
		return "related"
	}
}

// ---- PostgreSQL ----------------------------------------------------------

type platformPostgresStore struct{ db *sql.DB }

// NewTaskPlatformPostgresStore wires the engagement store to PostgreSQL.
func NewTaskPlatformPostgresStore(db *sql.DB) TaskPlatformStore {
	return &platformPostgresStore{db: db}
}

func (p *platformPostgresStore) ListCategories(ctx context.Context) ([]Category, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, name, COALESCE(color,''), created_at FROM engine.task_categories ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Category
	for rows.Next() {
		var c Category
		if err := rows.Scan(&c.ID, &c.Name, &c.Color, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *platformPostgresStore) CreateCategory(ctx context.Context, name, color string) (*Category, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("storage: category needs a name")
	}
	row := p.db.QueryRowContext(ctx, `
INSERT INTO engine.task_categories (name, color) VALUES ($1, NULLIF($2,''))
ON CONFLICT (lower(name)) DO UPDATE SET color = EXCLUDED.color
RETURNING id, name, COALESCE(color,''), created_at`, name, color)
	var c Category
	if err := row.Scan(&c.ID, &c.Name, &c.Color, &c.CreatedAt); err != nil {
		return nil, err
	}
	return &c, nil
}

func (p *platformPostgresStore) DeleteCategory(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.task_categories WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPlatformNotFound
	}
	return nil
}

const templateCols = `id, name, COALESCE(description,''), COALESCE(goal,''), COALESCE(mode,''), skills, created_at`

func scanTemplate(row interface{ Scan(...any) error }) (*Template, error) {
	var t Template
	var created sql.NullTime
	if err := row.Scan(&t.ID, &t.Name, &t.Description, &t.Goal, &t.Mode, &t.Skills, &created); err != nil {
		return nil, err
	}
	if created.Valid {
		t.CreatedAt = created.Time
	}
	return &t, nil
}

func (p *platformPostgresStore) ListTemplates(ctx context.Context) ([]Template, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT `+templateCols+` FROM engine.task_templates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Template
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (p *platformPostgresStore) GetTemplate(ctx context.Context, id string) (*Template, error) {
	row := p.db.QueryRowContext(ctx, `SELECT `+templateCols+` FROM engine.task_templates WHERE id=$1`, id)
	t, err := scanTemplate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPlatformNotFound
	}
	return t, err
}

func (p *platformPostgresStore) CreateTemplate(ctx context.Context, t *Template) (*Template, error) {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return nil, fmt.Errorf("storage: template needs a name")
	}
	if t.Skills == nil {
		t.Skills = []string{}
	}
	row := p.db.QueryRowContext(ctx, `
INSERT INTO engine.task_templates (name, description, goal, mode, skills)
VALUES ($1, NULLIF($2,''), NULLIF($3,''), NULLIF($4,''), $5)
ON CONFLICT (lower(name)) DO UPDATE SET
  description = EXCLUDED.description, goal = EXCLUDED.goal,
  mode = EXCLUDED.mode, skills = EXCLUDED.skills
RETURNING `+templateCols,
		t.Name, t.Description, t.Goal, t.Mode, t.Skills)
	return scanTemplate(row)
}

func (p *platformPostgresStore) UpdateTemplate(ctx context.Context, id string, t *Template) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return fmt.Errorf("storage: template needs a name")
	}
	if t.Skills == nil {
		t.Skills = []string{}
	}
	res, err := p.db.ExecContext(ctx, `
UPDATE engine.task_templates
SET name=$2, description=NULLIF($3,''), goal=NULLIF($4,''), mode=NULLIF($5,''), skills=$6
WHERE id=$1`, id, t.Name, t.Description, t.Goal, t.Mode, t.Skills)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPlatformNotFound
	}
	return nil
}

func (p *platformPostgresStore) DeleteTemplate(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.task_templates WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPlatformNotFound
	}
	return nil
}

func (p *platformPostgresStore) SetTaskLabels(ctx context.Context, taskID, categoryID, templateID string) error {
	_, err := p.db.ExecContext(ctx, `
INSERT INTO engine.task_labels (task_id, category_id, template_id)
VALUES ($1, NULLIF($2,'')::uuid, NULLIF($3,'')::uuid)
ON CONFLICT (task_id) DO UPDATE SET
  category_id = EXCLUDED.category_id, template_id = EXCLUDED.template_id`,
		taskID, categoryID, templateID)
	return err
}

func (p *platformPostgresStore) TaskLabels(ctx context.Context, taskID string) (*TaskLabels, error) {
	row := p.db.QueryRowContext(ctx,
		`SELECT task_id, COALESCE(category_id::text,''), COALESCE(template_id::text,'') FROM engine.task_labels WHERE task_id=$1`, taskID)
	var l TaskLabels
	if err := row.Scan(&l.TaskID, &l.CategoryID, &l.TemplateID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &TaskLabels{TaskID: taskID}, nil
		}
		return nil, err
	}
	return &l, nil
}

func (p *platformPostgresStore) AddTaskRelation(ctx context.Context, taskID, relatedID, relation string) error {
	if taskID == relatedID {
		return fmt.Errorf("storage: a task cannot relate to itself")
	}
	_, err := p.db.ExecContext(ctx, `
INSERT INTO engine.task_relations (task_id, related_task_id, relation)
VALUES ($1,$2,$3) ON CONFLICT (task_id, related_task_id, relation) DO NOTHING`,
		taskID, relatedID, validateRelation(relation))
	return err
}

func (p *platformPostgresStore) ListTaskRelations(ctx context.Context, taskID string) ([]TaskRelation, error) {
	rows, err := p.db.QueryContext(ctx, `
SELECT task_id, related_task_id, relation FROM engine.task_relations
WHERE task_id=$1 OR related_task_id=$1 ORDER BY relation`, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []TaskRelation
	for rows.Next() {
		var r TaskRelation
		if err := rows.Scan(&r.TaskID, &r.RelatedTaskID, &r.Relation); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *platformPostgresStore) DeleteTaskRelation(ctx context.Context, taskID, relatedID, relation string) error {
	res, err := p.db.ExecContext(ctx, `
DELETE FROM engine.task_relations WHERE task_id=$1 AND related_task_id=$2 AND relation=$3`,
		taskID, relatedID, validateRelation(relation))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPlatformNotFound
	}
	return nil
}

// ---- in-memory twin (tests, SQLite mode) --------------------------------

type platformMemoryStore struct {
	mu         sync.Mutex
	categories map[string]Category
	templates  map[string]Template
	labels     map[string]TaskLabels
	relations  map[string]TaskRelation
	seq        int
}

// NewTaskPlatformMemoryStore returns the in-memory twin.
func NewTaskPlatformMemoryStore() TaskPlatformStore {
	return &platformMemoryStore{
		categories: map[string]Category{},
		templates:  map[string]Template{},
		labels:     map[string]TaskLabels{},
		relations:  map[string]TaskRelation{},
	}
}

func (m *platformMemoryStore) ListCategories(_ context.Context) ([]Category, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Category, 0, len(m.categories))
	for _, c := range m.categories {
		out = append(out, c)
	}
	return out, nil
}

func (m *platformMemoryStore) CreateCategory(_ context.Context, name, color string) (*Category, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("storage: category needs a name")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.categories {
		if strings.EqualFold(c.Name, name) {
			c.Color = color
			m.categories[c.ID] = c
			return &c, nil
		}
	}
	m.seq++
	c := Category{ID: uuid.NewString(), Name: name, Color: color, CreatedAt: time.Now().UTC()}
	m.categories[c.ID] = c
	return &c, nil
}

func (m *platformMemoryStore) DeleteCategory(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.categories[id]; !ok {
		return ErrPlatformNotFound
	}
	delete(m.categories, id)
	return nil
}

func (m *platformMemoryStore) ListTemplates(_ context.Context) ([]Template, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Template, 0, len(m.templates))
	for _, t := range m.templates {
		out = append(out, t)
	}
	return out, nil
}

func (m *platformMemoryStore) GetTemplate(_ context.Context, id string) (*Template, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.templates[id]; ok {
		return &t, nil
	}
	return nil, ErrPlatformNotFound
}

func (m *platformMemoryStore) CreateTemplate(_ context.Context, t *Template) (*Template, error) {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return nil, fmt.Errorf("storage: template needs a name")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, have := range m.templates {
		if strings.EqualFold(have.Name, t.Name) {
			cp := *t
			cp.ID = have.ID
			cp.CreatedAt = have.CreatedAt
			m.templates[have.ID] = cp
			return &cp, nil
		}
	}
	m.seq++
	cp := *t
	cp.ID = uuid.NewString()
	cp.CreatedAt = time.Now().UTC()
	m.templates[cp.ID] = cp
	return &cp, nil
}

func (m *platformMemoryStore) UpdateTemplate(_ context.Context, id string, t *Template) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return fmt.Errorf("storage: template needs a name")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.templates[id]; !ok {
		return ErrPlatformNotFound
	}
	cp := *t
	cp.ID = id
	m.templates[id] = cp
	return nil
}

func (m *platformMemoryStore) DeleteTemplate(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.templates[id]; !ok {
		return ErrPlatformNotFound
	}
	delete(m.templates, id)
	return nil
}

func (m *platformMemoryStore) SetTaskLabels(_ context.Context, taskID, categoryID, templateID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.labels[taskID] = TaskLabels{TaskID: taskID, CategoryID: categoryID, TemplateID: templateID}
	return nil
}

func (m *platformMemoryStore) TaskLabels(_ context.Context, taskID string) (*TaskLabels, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.labels[taskID]; ok {
		return &l, nil
	}
	return &TaskLabels{TaskID: taskID}, nil
}

func (m *platformMemoryStore) AddTaskRelation(_ context.Context, taskID, relatedID, relation string) error {
	if taskID == relatedID {
		return fmt.Errorf("storage: a task cannot relate to itself")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := TaskRelation{TaskID: taskID, RelatedTaskID: relatedID, Relation: validateRelation(relation)}
	m.relations[r.TaskID+"|"+r.RelatedTaskID+"|"+r.Relation] = r
	return nil
}

func (m *platformMemoryStore) ListTaskRelations(_ context.Context, taskID string) ([]TaskRelation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []TaskRelation
	for _, r := range m.relations {
		if r.TaskID == taskID || r.RelatedTaskID == taskID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *platformMemoryStore) DeleteTaskRelation(_ context.Context, taskID, relatedID, relation string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := taskID + "|" + relatedID + "|" + validateRelation(relation)
	if _, ok := m.relations[key]; !ok {
		return ErrPlatformNotFound
	}
	delete(m.relations, key)
	return nil
}
