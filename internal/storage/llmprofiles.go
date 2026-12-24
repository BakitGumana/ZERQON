package storage

// LLM profile registry (gap-closure G2.1): named provider endpoints the v2
// engine calls through internal/llmpool. Rows live in engine.llm_profiles
// (migration 0001); the API key never touches the table - it is sealed via
// the injected KeySealer (auth.SecretsStore in production, AES-256-GCM) and
// only a masked hint is kept in the metadata JSONB. Priority, rate limit and
// the active star ride in metadata too, so 0001's schema needs no changes.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
)

// LLM profile formats (llmpool.Format values).
const (
	LLMFormatAnthropic       = "anthropic"
	LLMFormatOpenAI          = "openai"
	LLMFormatOpenAIResponses = "openai-responses"
	LLMFormatOllama          = "ollama"
)

// LLMProfile is one named provider endpoint. APIKey is write-only: Create/
// Update take it, List never returns it.
type LLMProfile struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Format    string     `json:"format"`
	BaseURL   string     `json:"base_url,omitempty"`
	Model     string     `json:"model"`
	Priority  int        `json:"priority"`
	RateRPM   int        `json:"rate_rpm,omitempty"`
	MaxTokens int        `json:"max_tokens,omitempty"`
	Active    bool       `json:"active"`
	KeyHint   string     `json:"key_hint,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// KeySealer stores API keys encrypted at rest. auth.SecretsStore satisfies
// it; the indirection keeps storage from importing auth.
type KeySealer interface {
	Set(ctx context.Context, name string, value []byte) error
	Get(ctx context.Context, name string) ([]byte, error)
	Delete(ctx context.Context, name string) error
}

// LLMProfileStore persists profiles (+ sealed keys) and the active star.
type LLMProfileStore interface {
	List(ctx context.Context) ([]LLMProfile, error)
	Create(ctx context.Context, p *LLMProfile, apiKey string) error
	Update(ctx context.Context, p *LLMProfile, apiKey *string) error
	Delete(ctx context.Context, id string) error
	SetActive(ctx context.Context, id string) error
	// APIKey returns the unsealed key for one profile (engine-side use).
	APIKey(ctx context.Context, id string) (string, error)
	// RecentUsage is the console's ledger view (engine.llm_usage rows).
	RecentUsage(ctx context.Context, limit int) ([]LLMUsageRow, error)
	// RecordUsage appends one ledger row: which profile/model actually
	// served a call, with token counts. The memory twin stores nothing.
	RecordUsage(ctx context.Context, row *LLMUsageRow) error
}

// LLMUsageRow is one ledger entry.
type LLMUsageRow struct {
	ID        int64      `json:"id"`
	TaskID    string     `json:"task_id,omitempty"`
	ProfileID string     `json:"profile_id,omitempty"`
	Role      string     `json:"role,omitempty"`
	Model     string     `json:"model,omitempty"`
	TokensIn  int64      `json:"tokens_in"`
	TokensOut int64      `json:"tokens_out"`
	CacheRead int64      `json:"cache_read"`
	At        *time.Time `json:"at,omitempty"`
}

// ValidateLLMProfile checks the fields the llmpool adapters require.
func ValidateLLMProfile(p *LLMProfile) error {
	if p == nil || p.Name == "" {
		return errors.New("profile name is required")
	}
	switch p.Format {
	case LLMFormatAnthropic, LLMFormatOpenAI, LLMFormatOpenAIResponses, LLMFormatOllama:
	default:
		return fmt.Errorf("unknown format %q (want anthropic|openai|openai-responses|ollama)", p.Format)
	}
	if p.Model == "" {
		return errors.New("model is required")
	}
	if p.Format != LLMFormatOllama && p.BaseURL == "" {
		return errors.New("base_url is required for hosted providers")
	}
	if p.Priority < 0 {
		return errors.New("priority must be >= 0")
	}
	if p.RateRPM < 0 {
		return errors.New("rate_rpm must be >= 0")
	}
	if p.MaxTokens < 0 || p.MaxTokens > 200_000 {
		return errors.New("max_tokens must be between 0 and 200000 (0 = the caller's cap)")
	}
	return nil
}

func keyName(id string) string { return "llmkey:" + id }

type meta struct {
	Priority  int    `json:"priority,omitempty"`
	RateRPM   int    `json:"rate_rpm,omitempty"`
	MaxTokens int    `json:"max_tokens,omitempty"`
	Active    bool   `json:"active,omitempty"`
	KeyHint   string `json:"key_hint,omitempty"`
}

func (m meta) blob() string {
	b, _ := json.Marshal(m)
	return string(b)
}

func parseMeta(raw []byte) meta {
	var m meta
	_ = json.Unmarshal(raw, &m)
	return m
}

// maskKey reduces an API key to its tail for display.
func maskKey(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "••••"
	}
	return "••••" + k[len(k)-4:]
}

// ---- PostgreSQL -----------------------------------------------------------

// LLMProfilePostgresStore persists profiles in engine.llm_profiles and keys
// via the sealer.
type LLMProfilePostgresStore struct {
	db     *sql.DB
	sealer KeySealer
}

// NewLLMProfilePostgresStore wires the store to PostgreSQL.
func NewLLMProfilePostgresStore(db *sql.DB, sealer KeySealer) *LLMProfilePostgresStore {
	return &LLMProfilePostgresStore{db: db, sealer: sealer}
}

func (p *LLMProfilePostgresStore) List(ctx context.Context) ([]LLMProfile, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, name, format, COALESCE(base_url,''), model, metadata, created_at
		 FROM engine.llm_profiles ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []LLMProfile
	for rows.Next() {
		var pr LLMProfile
		var raw []byte
		var created sql.NullTime
		if err := rows.Scan(&pr.ID, &pr.Name, &pr.Format, &pr.BaseURL, &pr.Model, &raw, &created); err != nil {
			return nil, err
		}
		m := parseMeta(raw)
		pr.Priority, pr.RateRPM, pr.MaxTokens, pr.Active, pr.KeyHint = m.Priority, m.RateRPM, m.MaxTokens, m.Active, m.KeyHint
		if created.Valid {
			pr.CreatedAt = &created.Time
		}
		out = append(out, pr)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out, rows.Err()
}

func (p *LLMProfilePostgresStore) Create(ctx context.Context, pr *LLMProfile, apiKey string) error {
	if err := ValidateLLMProfile(pr); err != nil {
		return err
	}
	if pr.ID == "" {
		pr.ID = uuid.NewString()
	}
	if apiKey == "" && pr.Format != LLMFormatOllama {
		return errors.New("api_key is required for hosted providers (empty only for ollama)")
	}
	if apiKey != "" {
		if err := p.sealer.Set(ctx, keyName(pr.ID), []byte(apiKey)); err != nil {
			return fmt.Errorf("sealing api key: %w", err)
		}
		pr.KeyHint = maskKey(apiKey)
	}
	m := meta{Priority: pr.Priority, RateRPM: pr.RateRPM, MaxTokens: pr.MaxTokens, Active: pr.Active, KeyHint: pr.KeyHint}
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO engine.llm_profiles (id, name, format, base_url, model, metadata)
		 VALUES ($1,$2,$3,NULLIF($4,''),$5,$6::jsonb)`,
		pr.ID, pr.Name, pr.Format, pr.BaseURL, pr.Model, m.blob())
	return err
}

func (p *LLMProfilePostgresStore) Update(ctx context.Context, pr *LLMProfile, apiKey *string) error {
	if err := ValidateLLMProfile(pr); err != nil {
		return err
	}
	m := meta{Priority: pr.Priority, RateRPM: pr.RateRPM, MaxTokens: pr.MaxTokens, Active: pr.Active, KeyHint: pr.KeyHint}
	if apiKey != nil && *apiKey != "" {
		if err := p.sealer.Set(ctx, keyName(pr.ID), []byte(*apiKey)); err != nil {
			return fmt.Errorf("sealing api key: %w", err)
		}
		m.KeyHint = maskKey(*apiKey)
	}
	res, err := p.db.ExecContext(ctx,
		`UPDATE engine.llm_profiles SET name=$2, format=$3, base_url=NULLIF($4,''), model=$5, metadata=$6::jsonb
		 WHERE id=$1`,
		pr.ID, pr.Name, pr.Format, pr.BaseURL, pr.Model, m.blob())
	if err != nil {
		return err
	}
	return requireRow(res)
}

func (p *LLMProfilePostgresStore) Delete(ctx context.Context, id string) error {
	_ = p.sealer.Delete(ctx, keyName(id)) // key cleanup is best-effort
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.llm_profiles WHERE id=$1`, id)
	if err != nil {
		return err
	}
	return requireRow(res)
}

func (p *LLMProfilePostgresStore) SetActive(ctx context.Context, id string) error {
	// clear every star, then set exactly one; one transaction
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE engine.llm_profiles SET metadata = jsonb_set(metadata, '{active}', 'false'::jsonb) WHERE (metadata->>'active')::boolean IS TRUE`); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE engine.llm_profiles SET metadata = jsonb_set(COALESCE(metadata,'{}'::jsonb), '{active}', 'true'::jsonb) WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.New("not found")
	}
	return tx.Commit()
}

func (p *LLMProfilePostgresStore) APIKey(ctx context.Context, id string) (string, error) {
	b, err := p.sealer.Get(ctx, keyName(id))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// RecordUsage appends one usage ledger row.
func (p *LLMProfilePostgresStore) RecordUsage(ctx context.Context, row *LLMUsageRow) error {
	if row == nil {
		return nil
	}
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO engine.llm_usage (task_id, profile_id, role, model, tokens_in, tokens_out, cache_read, at)
		 VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, NULLIF($3,''), NULLIF($4,''), $5, $6, $7,
		 COALESCE($8, now()))`,
		row.TaskID, row.ProfileID, row.Role, row.Model, row.TokensIn, row.TokensOut, row.CacheRead, row.At)
	return err
}

func (p *LLMProfilePostgresStore) RecentUsage(ctx context.Context, limit int) ([]LLMUsageRow, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, COALESCE(task_id::text,''), COALESCE(profile_id::text,''), COALESCE(role,''), COALESCE(model,''),
			tokens_in, tokens_out, cache_read, at
		 FROM engine.llm_usage ORDER BY at DESC LIMIT `+fmt.Sprint(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []LLMUsageRow
	for rows.Next() {
		var r LLMUsageRow
		var at sql.NullTime
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ProfileID, &r.Role, &r.Model, &r.TokensIn, &r.TokensOut, &r.CacheRead, &at); err != nil {
			return nil, err
		}
		if at.Valid {
			r.At = &at.Time
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- memory (tests) -------------------------------------------------------

type memoryLLMProfiles struct {
	profiles map[string]LLMProfile
	keys     map[string]string
	usage    []LLMUsageRow
}

// NewMemoryLLMProfiles builds the hermetic twin.
func NewMemoryLLMProfiles() LLMProfileStore {
	return &memoryLLMProfiles{profiles: map[string]LLMProfile{}, keys: map[string]string{}}
}

func (m *memoryLLMProfiles) List(_ context.Context) ([]LLMProfile, error) {
	var out []LLMProfile
	for _, p := range m.profiles {
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out, nil
}

func (m *memoryLLMProfiles) Create(_ context.Context, pr *LLMProfile, apiKey string) error {
	if err := ValidateLLMProfile(pr); err != nil {
		return err
	}
	if pr.ID == "" {
		pr.ID = uuid.NewString()
	}
	if apiKey == "" && pr.Format != LLMFormatOllama {
		return errors.New("api_key is required for hosted providers (empty only for ollama)")
	}
	if apiKey != "" {
		m.keys[pr.ID] = apiKey
		pr.KeyHint = maskKey(apiKey)
	}
	m.profiles[pr.ID] = *pr
	return nil
}

func (m *memoryLLMProfiles) Update(_ context.Context, pr *LLMProfile, apiKey *string) error {
	if err := ValidateLLMProfile(pr); err != nil {
		return err
	}
	if _, ok := m.profiles[pr.ID]; !ok {
		return errors.New("not found")
	}
	if apiKey != nil && *apiKey != "" {
		m.keys[pr.ID] = *apiKey
		pr.KeyHint = maskKey(*apiKey)
	}
	m.profiles[pr.ID] = *pr
	return nil
}

func (m *memoryLLMProfiles) Delete(_ context.Context, id string) error {
	if _, ok := m.profiles[id]; !ok {
		return errors.New("not found")
	}
	delete(m.profiles, id)
	delete(m.keys, id)
	return nil
}

func (m *memoryLLMProfiles) SetActive(_ context.Context, id string) error {
	if _, ok := m.profiles[id]; !ok {
		return errors.New("not found")
	}
	for k, p := range m.profiles {
		p.Active = k == id
		m.profiles[k] = p
	}
	return nil
}

func (m *memoryLLMProfiles) APIKey(_ context.Context, id string) (string, error) {
	if k, ok := m.keys[id]; ok {
		return k, nil
	}
	return "", errors.New("not found")
}

func (m *memoryLLMProfiles) RecentUsage(_ context.Context, limit int) ([]LLMUsageRow, error) {
	return m.usage, nil
}

func (m *memoryLLMProfiles) RecordUsage(_ context.Context, row *LLMUsageRow) error {
	if row == nil {
		return nil
	}
	m.usage = append(m.usage, *row)
	return nil
}
