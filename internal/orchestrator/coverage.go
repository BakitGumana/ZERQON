package orchestrator

// The coverage ledger (roadmap v2, operator-visibility tier): every intent
// the planner adds is a CELL - a commitment with a recorded outcome. Cells
// auto-close from intent completion (success or failure: the outcome is
// the fact, and a failed pass is closed "failed", not left open forever);
// the operator closes a stuck one with a WAIVE, which is a decision with a
// name on it, never a silent skip.
//
// Campaign-scoped and in-memory on purpose: the intents the cells mirror
// are queue state, and the console reads the same ledger through the live
// engine handle. The graph keeps the traces; the ledger keeps the truth.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// Cell states.
const (
	CellOpen   = "open"
	CellClosed = "closed"
	CellWaived = "waived"
)

// CoverageCell is one planned commitment and its outcome.
type CoverageCell struct {
	Key      string    `json:"key"`
	Why      string    `json:"why"`
	Required bool      `json:"required"`
	State    string    `json:"state"`
	Outcome  string    `json:"outcome,omitempty"`
	By       string    `json:"by,omitempty"`
	At       time.Time `json:"at,omitempty"`
}

// Coverage is the campaign's cell ledger.
type Coverage struct {
	mu    sync.Mutex
	cells map[string]*CoverageCell
	order []string
}

// NewCoverage builds an empty ledger.
func NewCoverage() *Coverage {
	return &Coverage{cells: map[string]*CoverageCell{}}
}

// cellKey derives the ledger key from an intent: kind + objective, so the
// planner that re-proposes the same work hits the same cell.
func cellKey(in *core.Intent) string {
	o := strings.TrimSpace(retryBaseObjective(in.Objective)) // a retry is the same commitment
	if len(o) > 80 {
		o = o[:80]
	}
	return kindOf(*in) + ":" + o
}

// RegisterForIntent adds (or keeps) the cell an intent commits to.
// Idempotent: a planner that re-proposes the same work must not grow the
// ledger.
func (c *Coverage) RegisterForIntent(in *core.Intent) {
	if c == nil || in == nil {
		return
	}
	key := cellKey(in)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.cells[key]; ok {
		return
	}
	c.cells[key] = &CoverageCell{Key: key, Why: in.Objective, Required: true, State: CellOpen}
	c.order = append(c.order, key)
}

// CloseForIntent records the intent outcome on its cell - success or
// failure, the outcome is the fact.
func (c *Coverage) CloseForIntent(in *core.Intent, outcome string) {
	if c == nil || in == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cell, ok := c.cells[cellKey(in)]
	if !ok || cell.State != CellOpen {
		return // waived or unknown: nothing to close
	}
	cell.State = CellClosed
	cell.Outcome = outcome
	cell.By = "worker"
	cell.At = time.Now().UTC()
}

// Waive closes an open cell as an operator decision.
func (c *Coverage) Waive(key, by string) error {
	if c == nil {
		return errors.New("coverage: no ledger for this run")
	}
	if strings.TrimSpace(by) == "" {
		by = "operator"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cell, ok := c.cells[key]
	if !ok {
		return fmt.Errorf("coverage: unknown cell %q", key)
	}
	if cell.State != CellOpen {
		return fmt.Errorf("coverage: cell %q is already %s", key, cell.State)
	}
	cell.State = CellWaived
	cell.By = by
	cell.At = time.Now().UTC()
	return nil
}

// Cells returns the ledger in registration order.
func (c *Coverage) Cells() []CoverageCell {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]CoverageCell, 0, len(c.order))
	for _, k := range c.order {
		out = append(out, *c.cells[k])
	}
	return out
}

// Open counts the cells still open.
func (c *Coverage) Open() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, cell := range c.cells {
		if cell.State == CellOpen {
			n++
		}
	}
	return n
}
