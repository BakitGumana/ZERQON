// Package llmrec is the token accounting ledger: every model call records
// its spend so budgets are grounded in reality and the console can show what
// a task cost (plan: llm_usage rows counted after restart).
package llmrec

import (
	"context"
	"time"
)

// Record is one model call's accounting row.
type Record struct {
	TaskID    string
	IntentID  string
	Profile   string // profile name; the DB keeps it in model+role context
	Model     string
	Role      string // planner | worker | wrapup | chat | ...
	TokensIn  int64
	TokensOut int64
	CacheRead int64
	At        time.Time
}

// Summary aggregates one task's spend.
type Summary struct {
	Calls       int   `json:"calls"`
	TokensIn    int64 `json:"tokens_in"`
	TokensOut   int64 `json:"tokens_out"`
	CacheRead   int64 `json:"cache_read"`
	TotalTokens int64 `json:"total_tokens"`
}

// Ledger persists usage records.
type Ledger interface {
	Record(ctx context.Context, r *Record) error
	Usage(ctx context.Context, taskID string) (*Summary, error)
}

// MemoryLedger keeps records in RAM (tests, offline engine).
type MemoryLedger struct {
	records []Record
}

// NewMemoryLedger returns an empty ledger.
func NewMemoryLedger() *MemoryLedger { return &MemoryLedger{} }

func (m *MemoryLedger) Record(ctx context.Context, r *Record) error {
	if r.At.IsZero() {
		r.At = time.Now().UTC()
	}
	m.records = append(m.records, *r)
	return nil
}

func (m *MemoryLedger) Usage(ctx context.Context, taskID string) (*Summary, error) {
	s := &Summary{}
	for _, r := range m.records {
		if taskID != "" && r.TaskID != taskID {
			continue
		}
		s.Calls++
		s.TokensIn += r.TokensIn
		s.TokensOut += r.TokensOut
		s.CacheRead += r.CacheRead
	}
	s.TotalTokens = s.TokensIn + s.TokensOut
	return s, nil
}
