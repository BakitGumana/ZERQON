// Package analyst runs advisory local-model passes over stored evidence.
//
// It reads findings from the store, builds a compact redacted case file,
// asks the local model for one JSON object, validates it, and stores it as
// a FindingAnalysis. It never sends a network request, never mutates a
// finding's verdict/severity/confidence, and fails closed: a bad model
// reply is simply not stored.
package analyst

import (
	"context"
	"errors"
	"fmt"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// CircuitBreakerAfter is the number of consecutive model failures that stops
// a review run (endpoint gone, model missing, GPU wedged). One event, no
// retry storm.
const CircuitBreakerAfter = 3

// Options tunes one review pass.
type Options struct {
	// FindingIDs restricts the pass to specific findings. Empty = eligible
	// verdicts only.
	FindingIDs []string

	// All includes every verdict, not just suspected + inconclusive.
	All bool

	// Deep labels the pass as the deep-review model's (replaces any
	// existing row for that finding).
	Deep bool

	// Force re-analyzes findings that already have a stored analysis.
	Force bool
}

// Result summarizes one review pass for the CLI and the console.
type Result struct {
	ScanID   string   `json:"scan_id"`
	Model    string   `json:"model"`
	Pass     string   `json:"pass"`
	Eligible int      `json:"eligible"`
	Analyzed int      `json:"analyzed"`
	Skipped  int      `json:"skipped"`
	Failed   int      `json:"failed"`
	Tokens   int      `json:"tokens"`
	Stopped  string   `json:"stopped,omitempty"` // budget | circuit | cancelled
	Errors   []string `json:"errors,omitempty"`
}

// Analyzer runs advisory passes over one scan's findings.
type Analyzer struct {
	store  *storage.Store
	client llm.Client
	cfg    llm.Config
	// Evidence (optional) is the v2 campaign's evidence store: when set,
	// the narrative's case file merges the campaign's verified findings
	// with the classic table's rows - the report covers both sources.
	Evidence evidence.Store
	// Graph (optional) is the v2 campaign graph: when set, the narrative
	// also receives the task goal, the todolist statuses and the planner's
	// final report, so the narrative answers the operator's actual goal
	// (tier reached / stopped and why) instead of only severity counts.
	Graph *graph.Service
}

// New wires an analyzer to a client built from cfg.
func New(st *storage.Store, client llm.Client, cfg llm.Config) (*Analyzer, error) {
	if st == nil {
		return nil, fmt.Errorf("analyst: nil store")
	}
	if client == nil {
		return nil, fmt.Errorf("analyst: nil client")
	}
	cfg.Normalize()
	return &Analyzer{store: st, client: client, cfg: cfg}, nil
}

// NewFromConfig builds the configured client (the standard analyst pass).
func NewFromConfig(st *storage.Store, cfg llm.Config) (*Analyzer, error) {
	cfg.Normalize()
	client, err := llm.New(cfg)
	if err != nil {
		return nil, err
	}
	return New(st, client, cfg)
}

// Model reports the model tag this analyzer calls.
func (a *Analyzer) Model() string { return a.client.Model() }

// Review analyzes the eligible findings of a finished scan. It is safe to
// call concurrently with reads; rows are written per finding as they land.
func (a *Analyzer) Review(ctx context.Context, scanID string, opts Options) (*Result, error) {
	scan, err := a.store.GetScan(scanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("analyst: scan %s not found", scanID)
	}

	findings, err := a.store.ListFindings(scanID)
	if err != nil {
		return nil, fmt.Errorf("analyst: list findings: %w", err)
	}

	existing, _ := a.store.ListFindingAnalysis(scanID)
	pass := core.PassDefault
	if opts.Deep {
		pass = core.PassDeep
	}
	model := a.client.Model()

	res := &Result{ScanID: scanID, Model: model, Pass: pass}
	failed := 0

	for i := range findings {
		f := findings[i]
		if ctx.Err() != nil {
			res.Stopped = "cancelled"
			break
		}
		if !inScope(f.Finding, opts) {
			continue
		}
		res.Eligible++
		if prev, ok := existing[f.ID]; ok && !opts.Force && passOf(prev) == passLabel(opts.Deep) {
			res.Skipped++
			continue
		}

		// budget: stop before making the call that would exceed it
		if a.cfg.BudgetTokens > 0 && res.Tokens >= a.cfg.BudgetTokens {
			res.Stopped = "budget"
			break
		}

		callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout())
		usage, analysis, err := a.analyzeOne(callCtx, f.Finding, pass, opts)
		cancel()
		res.Tokens += usage.Total()
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				res.Stopped = "cancelled"
				break
			}
			res.Failed++
			failed++
			if len(res.Errors) < 5 {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", shortRef(&f.Finding), err))
			}
			if failed >= CircuitBreakerAfter {
				res.Stopped = "circuit"
				break
			}
			continue
		}
		failed = 0
		if analysis == nil {
			res.Skipped++
			continue
		}
		if ctx.Err() != nil { // cancelled mid-run: store nothing new
			res.Stopped = "cancelled"
			break
		}
		if err := a.store.PutFindingAnalysis(analysis); err != nil {
			res.Failed++
			if len(res.Errors) < 5 {
				res.Errors = append(res.Errors, fmt.Sprintf("store: %v", err))
			}
			continue
		}
		res.Analyzed++
	}
	return res, nil
}

// analyzeOne builds the prompt, calls the model, validates the reply.
// A nil analysis with nil error means "nothing stored" (invalid reply).
func (a *Analyzer) analyzeOne(ctx context.Context, f core.Finding, pass string, opts Options) (llm.Usage, *core.FindingAnalysis, error) {
	user, allowed := CaseFile(f, a.cfg.Redact)
	var raw rawAnalysis
	usage, err := a.client.ChatJSON(ctx, SystemPrompt, user, &raw)
	if err != nil {
		return usage, nil, err
	}
	analysis, err := normalize(&raw, f, a.client.Model(), pass, allowed)
	if err != nil {
		return usage, nil, err
	}
	return usage, analysis, nil
}

// inScope applies the finding-id filter and the default verdict filter
// (suspected + inconclusive unless All is set).
func inScope(f core.Finding, opts Options) bool {
	if len(opts.FindingIDs) > 0 {
		want := make(map[string]bool, len(opts.FindingIDs))
		for _, id := range opts.FindingIDs {
			want[id] = true
		}
		return want[f.ID]
	}
	if opts.All {
		return true
	}
	switch f.Verdict {
	case core.VerdictSuspected, core.VerdictInconclusive:
		return true
	default:
		return false
	}
}

func passOf(a core.FindingAnalysis) string {
	if a.Pass == "" {
		return core.PassDefault
	}
	return a.Pass
}

func passLabel(deep bool) string {
	if deep {
		return core.PassDeep
	}
	return core.PassDefault
}

// shortRef is a stable one-line reference for logs/errors.
func shortRef(f *core.Finding) string {
	if f.ID != "" {
		return f.ID[:8]
	}
	return f.Fingerprint
}
