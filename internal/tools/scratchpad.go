package tools

// The scratchpad set (roadmap phase 3): the exploiter's private workspace -
// notes, a todo list, a threat model, and a coverage tracker. All four are
// in-process tools persisting to the task directory.
//
// Risk semantics (worth stating because it looks wrong at a glance): these
// are RiskREAD even though they write files. The Risk axis grades what a
// tool can do to the TARGET and the world beyond the task directory;
// scratchpads only ever touch the operator's own task dir, so they stay
// usable in read-only runs - a model that cannot take notes cannot run a
// long methodology. The same reasoning now covers `files` (task-dir
// confined); tools that touch the target or execute (sqli, bash) keep their
// write/destructive grades.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// requireTaskDir returns the task dir or an honest error.
func requireTaskDir(env *Env) (string, error) {
	if env == nil || env.TaskDir == "" {
		return "", fmt.Errorf("no task directory wired")
	}
	return env.TaskDir, nil
}

// ---- notes ------------------------------------------------------------------

// Notes is the run's long-term memory: append-only observations that must
// survive context compaction.
type Notes struct{}

func (n *Notes) Name() string { return "notes" }
func (n *Notes) Risk() Risk   { return RiskRead }

func (n *Notes) Summary() string {
	return "append to / read your private notes (survives context compaction; nothing is sent anywhere)"
}

func (n *Notes) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["append","read"]},
    "text":   {"type": "string", "description": "append: the note to add"}
  },
  "required": ["action"]
}`)
}

type notesArgs struct {
	Action string `json:"action"`
	Text   string `json:"text,omitempty"`
}

func (n *Notes) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a notesArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("notes: args: %w", err)
	}
	dir, err := requireTaskDir(env)
	if err != nil {
		return nil, fmt.Errorf("notes: %w", err)
	}
	path := filepath.Join(dir, "notes.md")
	switch a.Action {
	case "append":
		if strings.TrimSpace(a.Text) == "" {
			return nil, fmt.Errorf("notes: append needs text")
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("notes: %w", err)
		}
		defer f.Close() //nolint:errcheck // append-only
		if _, err := f.WriteString("- " + strings.TrimSpace(a.Text) + "\n"); err != nil {
			return nil, fmt.Errorf("notes: %w", err)
		}
		return &Result{Summary: "note recorded", Output: []byte("ok")}, nil
	case "read":
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return &Result{Summary: "no notes yet", Output: []byte("(empty)")}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("notes: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("%d chars of notes", len(data)), Output: data}, nil
	default:
		return nil, fmt.Errorf("notes: unknown action %q", a.Action)
	}
}

// ---- todo -------------------------------------------------------------------

// Todo is the plan-of-record: what the run intends to test, what is done.
type Todo struct{}

type todoItem struct {
	ID   int    `json:"id"`
	Item string `json:"item"`
	Done bool   `json:"done"`
}

func (t *Todo) Name() string { return "todo" }
func (t *Todo) Risk() Risk   { return RiskRead }

func (t *Todo) Summary() string {
	return "maintain your plan of record: add items, list them, mark them done"
}

func (t *Todo) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["add","list","done"]},
    "item":   {"type": "string", "description": "add: the item"},
    "id":     {"type": "integer", "description": "done: the item id"}
  },
  "required": ["action"]
}`)
}

type todoArgs struct {
	Action string `json:"action"`
	Item   string `json:"item,omitempty"`
	ID     int    `json:"id,omitempty"`
}

func todoPath(env *Env) (string, error) {
	dir, err := requireTaskDir(env)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "todo.json"), nil
}

func todoLoad(path string) []todoItem {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var items []todoItem
	if json.Unmarshal(data, &items) != nil {
		return nil
	}
	return items
}

func todoSave(path string, items []todoItem) error {
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func todoRender(items []todoItem) string {
	if len(items) == 0 {
		return "(no items)"
	}
	var b strings.Builder
	for _, it := range items {
		mark := "[ ]"
		if it.Done {
			mark = "[x]"
		}
		fmt.Fprintf(&b, "%s %d. %s\n", mark, it.ID, it.Item)
	}
	return b.String()
}

func (t *Todo) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a todoArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("todo: args: %w", err)
	}
	path, err := todoPath(env)
	if err != nil {
		return nil, fmt.Errorf("todo: %w", err)
	}
	items := todoLoad(path)
	switch a.Action {
	case "add":
		if strings.TrimSpace(a.Item) == "" {
			return nil, fmt.Errorf("todo: add needs item")
		}
		id := 1
		for _, it := range items {
			if it.ID >= id {
				id = it.ID + 1
			}
		}
		items = append(items, todoItem{ID: id, Item: strings.TrimSpace(a.Item)})
		if err := todoSave(path, items); err != nil {
			return nil, fmt.Errorf("todo: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("added item %d", id), Output: []byte(todoRender(items))}, nil
	case "list":
		return &Result{Summary: fmt.Sprintf("%d items", len(items)), Output: []byte(todoRender(items))}, nil
	case "done":
		found := false
		for i := range items {
			if items[i].ID == a.ID {
				items[i].Done = true
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("todo: no item %d", a.ID)
		}
		if err := todoSave(path, items); err != nil {
			return nil, fmt.Errorf("todo: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("item %d done", a.ID), Output: []byte(todoRender(items))}, nil
	default:
		return nil, fmt.Errorf("todo: unknown action %q", a.Action)
	}
}

// ---- threat_model -----------------------------------------------------------

// ThreatModel is the run's attack-surface model: assets, trust boundaries,
// hypotheses - written once and refined as evidence lands.
type ThreatModel struct{}

func (t *ThreatModel) Name() string { return "threat_model" }
func (t *ThreatModel) Risk() Risk   { return RiskRead }

func (t *ThreatModel) Summary() string {
	return "write or read your threat model: assets, trust boundaries, current hypotheses"
}

func (t *ThreatModel) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["set","read"]},
    "model":  {"type": "string", "description": "set: the full model (markdown)"}
  },
  "required": ["action"]
}`)
}

type threatModelArgs struct {
	Action string `json:"action"`
	Model  string `json:"model,omitempty"`
}

func (t *ThreatModel) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a threatModelArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("threat_model: args: %w", err)
	}
	dir, err := requireTaskDir(env)
	if err != nil {
		return nil, fmt.Errorf("threat_model: %w", err)
	}
	path := filepath.Join(dir, "threat_model.md")
	switch a.Action {
	case "set":
		if strings.TrimSpace(a.Model) == "" {
			return nil, fmt.Errorf("threat_model: set needs model")
		}
		if err := os.WriteFile(path, []byte(a.Model), 0o600); err != nil {
			return nil, fmt.Errorf("threat_model: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("model saved (%d chars)", len(a.Model)), Output: []byte("ok")}, nil
	case "read":
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return &Result{Summary: "no model yet", Output: []byte("(empty)")}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("threat_model: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("%d chars", len(data)), Output: data}, nil
	default:
		return nil, fmt.Errorf("threat_model: unknown action %q", a.Action)
	}
}

// ---- coverage ---------------------------------------------------------------

// Coverage is the tested-vs-missed tracker: every area the run touched gets
// a row, so the final summary can say what was NOT tested - the auditor's
// completeness report in miniature.
type Coverage struct{}

func (c *Coverage) Name() string { return "coverage" }
func (c *Coverage) Risk() Risk   { return RiskRead }

func (c *Coverage) Summary() string {
	return "track what you tested vs missed: mark areas (tested|missed|blocked), report the ledger"
}

func (c *Coverage) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["mark","report"]},
    "area":   {"type": "string", "description": "mark: e.g. /api/v1 auth, admin panel, file upload"},
    "status": {"type": "string", "enum": ["tested","missed","blocked"]}
  },
  "required": ["action"]
}`)
}

type coverageRow struct {
	Area   string `json:"area"`
	Status string `json:"status"`
}

type coverageArgs struct {
	Action string `json:"action"`
	Area   string `json:"area,omitempty"`
	Status string `json:"status,omitempty"`
}

func coveragePath(env *Env) (string, error) {
	dir, err := requireTaskDir(env)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "coverage.json"), nil
}

func coverageLoad(path string) []coverageRow {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rows []coverageRow
	if json.Unmarshal(data, &rows) != nil {
		return nil
	}
	return rows
}

func coverageSave(path string, rows []coverageRow) error {
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func coverageRender(rows []coverageRow) string {
	if len(rows) == 0 {
		return "(nothing tracked yet)"
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rank(rows[i].Status) != rank(rows[j].Status) {
			return rank(rows[i].Status) < rank(rows[j].Status)
		}
		return rows[i].Area < rows[j].Area
	})
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-8s %s\n", r.Status, r.Area)
	}
	return b.String()
}

// rank orders the render: missed first (the honest part), then blocked,
// then tested.
func rank(status string) int {
	switch status {
	case "missed":
		return 0
	case "blocked":
		return 1
	default:
		return 2
	}
}

func (c *Coverage) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a coverageArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("coverage: args: %w", err)
	}
	path, err := coveragePath(env)
	if err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	rows := coverageLoad(path)
	switch a.Action {
	case "mark":
		if strings.TrimSpace(a.Area) == "" {
			return nil, fmt.Errorf("coverage: mark needs area")
		}
		if a.Status != "tested" && a.Status != "missed" && a.Status != "blocked" {
			return nil, fmt.Errorf("coverage: status must be tested|missed|blocked")
		}
		found := false
		for i := range rows {
			if strings.EqualFold(rows[i].Area, a.Area) {
				rows[i].Status = a.Status
				found = true
			}
		}
		if !found {
			rows = append(rows, coverageRow{Area: strings.TrimSpace(a.Area), Status: a.Status})
		}
		if err := coverageSave(path, rows); err != nil {
			return nil, fmt.Errorf("coverage: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("%s -> %s", a.Area, a.Status), Output: []byte(coverageRender(rows))}, nil
	case "report":
		return &Result{Summary: fmt.Sprintf("%d areas tracked", len(rows)), Output: []byte(coverageRender(rows))}, nil
	default:
		return nil, fmt.Errorf("coverage: unknown action %q", a.Action)
	}
}
