package storage

// Chat stack persistence (gap-closure G4.1): HITL sessions and their
// transcripts. Rows live in engine.chat_sessions / engine.chat_messages
// (migration 0005). The transcript is the agent's context: it is re-read on
// every turn and compacted client-side beyond a window, so the store stays
// dumb - append + ordered read.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Chat message roles.
const (
	ChatRoleUser      = "user"
	ChatRoleAssistant = "assistant"
	ChatRoleSystem    = "system"
	ChatRoleTool      = "tool"
)

// ChatSession is one HITL conversation.
type ChatSession struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id,omitempty"`
	Title       string     `json:"title"`
	Archived    bool       `json:"archived"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
}

// ChatMessage is one transcript row.
type ChatMessage struct {
	ID        string     `json:"id"`
	SessionID string     `json:"session_id"`
	Role      string     `json:"role"`
	Body      string     `json:"body"`
	Tokens    int        `json:"tokens"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// ChatStore persists sessions and transcripts.
type ChatStore interface {
	CreateSession(ctx context.Context, s *ChatSession) error
	ListSessions(ctx context.Context, includeArchived bool) ([]ChatSession, error)
	GetSession(ctx context.Context, id string) (*ChatSession, error)
	RenameSession(ctx context.Context, id, title string) error
	ArchiveSession(ctx context.Context, id string, archived bool) error
	DeleteSession(ctx context.Context, id string) error
	AppendMessage(ctx context.Context, m *ChatMessage) error
	// ListMessages returns the transcript oldest-first (the agent reads it
	// in order); limit caps the tail, 0 means everything.
	ListMessages(ctx context.Context, sessionID string, limit int) ([]ChatMessage, error)
}

// ErrChatNotFound is returned for missing sessions.
var ErrChatNotFound = errors.New("chat: session not found")

// ValidateChatMessage enforces the role vocabulary the wire allows.
func ValidateChatMessage(m *ChatMessage) error {
	if m == nil || m.SessionID == "" {
		return errors.New("chat: session_id is required")
	}
	switch m.Role {
	case ChatRoleUser, ChatRoleAssistant, ChatRoleSystem, ChatRoleTool:
	default:
		return fmt.Errorf("chat: role %q must be user|assistant|system|tool", m.Role)
	}
	if m.Tokens < 0 {
		return errors.New("chat: tokens must be >= 0")
	}
	return nil
}

// ---- PostgreSQL -----------------------------------------------------------

// ChatPostgresStore persists chat rows in the engine schema.
type ChatPostgresStore struct {
	db *sql.DB
}

// NewChatPostgresStore wires the store to PostgreSQL.
func NewChatPostgresStore(db *sql.DB) *ChatPostgresStore {
	return &ChatPostgresStore{db: db}
}

func (p *ChatPostgresStore) CreateSession(ctx context.Context, s *ChatSession) error {
	if s.ID == "" {
		s.ID = uuid.NewString()
	}
	if s.Title == "" {
		s.Title = "New chat"
	}
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO engine.chat_sessions (id, workspace_id, title) VALUES ($1, NULLIF($2,''), $3)`,
		s.ID, s.WorkspaceID, s.Title)
	return err
}

func (p *ChatPostgresStore) ListSessions(ctx context.Context, includeArchived bool) ([]ChatSession, error) {
	q := `SELECT id, COALESCE(workspace_id,''), title, archived, created_at FROM engine.chat_sessions`
	if !includeArchived {
		q += ` WHERE archived = false`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := p.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []ChatSession
	for rows.Next() {
		var s ChatSession
		if err := rows.Scan(&s.ID, &s.WorkspaceID, &s.Title, &s.Archived, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *ChatPostgresStore) GetSession(ctx context.Context, id string) (*ChatSession, error) {
	var s ChatSession
	err := p.db.QueryRowContext(ctx,
		`SELECT id, COALESCE(workspace_id,''), title, archived, created_at FROM engine.chat_sessions WHERE id = $1`, id).
		Scan(&s.ID, &s.WorkspaceID, &s.Title, &s.Archived, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChatNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (p *ChatPostgresStore) RenameSession(ctx context.Context, id, title string) error {
	res, err := p.db.ExecContext(ctx, `UPDATE engine.chat_sessions SET title = $2 WHERE id = $1`, id, title)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChatNotFound
	}
	return nil
}

func (p *ChatPostgresStore) ArchiveSession(ctx context.Context, id string, archived bool) error {
	res, err := p.db.ExecContext(ctx, `UPDATE engine.chat_sessions SET archived = $2 WHERE id = $1`, id, archived)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChatNotFound
	}
	return nil
}

func (p *ChatPostgresStore) DeleteSession(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.chat_sessions WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChatNotFound
	}
	return nil
}

func (p *ChatPostgresStore) AppendMessage(ctx context.Context, m *ChatMessage) error {
	if err := ValidateChatMessage(m); err != nil {
		return err
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	return p.db.QueryRowContext(ctx,
		`INSERT INTO engine.chat_messages (id, session_id, role, body, tokens)
		 VALUES ($1,$2,$3,$4,$5) RETURNING created_at`,
		m.ID, m.SessionID, m.Role, m.Body, m.Tokens).Scan(&m.CreatedAt)
}

func (p *ChatPostgresStore) ListMessages(ctx context.Context, sessionID string, limit int) ([]ChatMessage, error) {
	q := `SELECT id, session_id, role, body, tokens, created_at FROM engine.chat_messages WHERE session_id = $1`
	args := []any{sessionID}
	if limit > 0 {
		// newest-first window, then re-ordered oldest-first for the reader
		q += ` ORDER BY created_at DESC, id DESC LIMIT $2`
		args = append(args, limit)
	} else {
		q += ` ORDER BY created_at, id`
	}
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []ChatMessage
	for rows.Next() {
		var m ChatMessage
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Role, &m.Body, &m.Tokens, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if limit > 0 {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out, nil
}

// ---- Memory ---------------------------------------------------------------

// ChatMemoryStore is the in-memory twin for tests and SQLite-less dev.
type ChatMemoryStore struct {
	sessions map[string]*ChatSession
	messages map[string][]ChatMessage
}

// NewChatMemoryStore builds an empty memory store.
func NewChatMemoryStore() *ChatMemoryStore {
	return &ChatMemoryStore{sessions: map[string]*ChatSession{}, messages: map[string][]ChatMessage{}}
}

func (m *ChatMemoryStore) CreateSession(_ context.Context, s *ChatSession) error {
	if s.ID == "" {
		s.ID = uuid.NewString()
	}
	if s.Title == "" {
		s.Title = "New chat"
	}
	now := time.Now().UTC()
	s.CreatedAt = &now
	cp := *s
	m.sessions[s.ID] = &cp
	return nil
}

func (m *ChatMemoryStore) ListSessions(_ context.Context, includeArchived bool) ([]ChatSession, error) {
	var out []ChatSession
	for _, s := range m.sessions {
		if !includeArchived && s.Archived {
			continue
		}
		out = append(out, *s)
	}
	for i := 1; i < len(out); i++ { // newest first
		for j := i; j > 0 && out[j].CreatedAt.Before(*out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (m *ChatMemoryStore) GetSession(_ context.Context, id string) (*ChatSession, error) {
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrChatNotFound
	}
	cp := *s
	return &cp, nil
}

func (m *ChatMemoryStore) RenameSession(_ context.Context, id, title string) error {
	s, ok := m.sessions[id]
	if !ok {
		return ErrChatNotFound
	}
	s.Title = title
	return nil
}

func (m *ChatMemoryStore) ArchiveSession(_ context.Context, id string, archived bool) error {
	s, ok := m.sessions[id]
	if !ok {
		return ErrChatNotFound
	}
	s.Archived = archived
	return nil
}

func (m *ChatMemoryStore) DeleteSession(_ context.Context, id string) error {
	if _, ok := m.sessions[id]; !ok {
		return ErrChatNotFound
	}
	delete(m.sessions, id)
	delete(m.messages, id)
	return nil
}

func (m *ChatMemoryStore) AppendMessage(_ context.Context, msg *ChatMessage) error {
	if err := ValidateChatMessage(msg); err != nil {
		return err
	}
	if msg.ID == "" {
		msg.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	msg.CreatedAt = &now
	cp := *msg
	m.messages[msg.SessionID] = append(m.messages[msg.SessionID], cp)
	return nil
}

func (m *ChatMemoryStore) ListMessages(_ context.Context, sessionID string, limit int) ([]ChatMessage, error) {
	all := m.messages[sessionID]
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	out := make([]ChatMessage, len(all))
	copy(out, all)
	return out, nil
}
