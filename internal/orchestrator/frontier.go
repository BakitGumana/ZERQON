package orchestrator

// Coverage frontier matrix (Phase 3.3 - Active-SLAM block): the
// existing coverage ledger is intent-shaped (kind + objective) - a
// commitment the planner made. This matrix is TARGET-shaped: host ×
// mechanism-class × surface cells, seeded from the intents the planner
// queues (the host/objective they name), closed only by evidence (an
// intent whose pass produced a finding or a verified fact on that cell),
// and rendered as the case file's TOP UNCOVERED - the unexplored map the
// planner dispatches into. A finish with open unwaived cells is REJECTED
// with a CORRECTION listing them: feedback to the model, never a veto -
// the model replies finish again with the cells consciously skipped, or
// plans them. Waived cells (operator decisions) never block a finish.
//
// Campaign-scoped and in-memory, exactly like the intent ledger: cells
// mirror queue + graph state the engine already owns.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// Frontier bounds.
const (
	frontierTopUncovered = 10 // rendered in the case file
	frontierMaxCells     = 400
	// frontierMaxBounces caps consecutive finish rejections: after this
	// many, the next repeated finish stands (recorded) - termination stays
	// guaranteed, and the model that will not accept cannot spin forever.
	frontierMaxBounces = 2
)

// Cell states.
const (
	CellUntested = "open"
	CellCovered  = "covered"
	// CellFrontierWaived is the operator's conscious skip: it neither
	// blocks a finish nor counts as covered.
	CellFrontierWaived = "waived"
)

// FrontierCell is one host × mechanism × surface cell.
type FrontierCell struct {
	// ID is the short handle ("c3") a planner waiver names the cell by.
	ID        string `json:"id"`
	Host      string `json:"host"`
	Mechanism string `json:"mechanism"` // injection | auth | transport | info | ...
	Surface   string `json:"surface"`   // the objective/path the seed named
	// Auth (M1): the auth-state dimension the intent declared
	// (anonymous, session, admin...) - "IDOR on /api/users as anonymous"
	// and "as admin" are DIFFERENT cells, not one covered twice.
	Auth    string `json:"auth,omitempty"`
	State   string `json:"state"`
	Outcome string `json:"outcome,omitempty"` // the closing evidence line
	// WaiveReason is why the PLANNER skipped the cell (empty on operator
	// waivers, which need no justification).
	WaiveReason string `json:"waive_reason,omitempty"`
}

// FrontierWaiver is the planner's reason for finishing without one cell.
type FrontierWaiver struct {
	Cell   string // cell id or key
	Reason string
}

// frontierKey identifies a cell.
func frontierKey(host, mechanism, surface string) string {
	return strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(mechanism)) +
		"|" + strings.TrimSpace(surface)
}

// frontierKeyAuth is the auth-aware key (M1): the auth-state dimension
// participates in placement. An intent without auth_context (or with the
// chassis default) keys the same cell as an anonymous one, so the legacy
// shape stays compatible.
func frontierKeyAuth(host, mechanism, surface, auth string) string {
	k := frontierKey(host, mechanism, surface)
	if a := strings.ToLower(strings.TrimSpace(auth)); a != "" && a != "default" && a != "anonymous" {
		return k + "|" + a
	}
	return k
}

// mechanismClasses: the closed vocabulary the matrix keys on. A seeded
// objective is classified by keyword, unknown prose landing in "info" -
// the matrix stays small and predictable, and the model can always name
// the class explicitly in its objective ("... SQL injection on the login
// form" seeds an injection cell whatever the prose order).
var mechanismKeywords = []struct {
	mech string
	keys []string
}{
	{"injection", []string{"inject", "sqli", "sql", "xss", "ssti", "command", "nosql", "payload"}},
	{"auth", []string{"auth", "login", "session", "password", "token", "privilege", "idor", "access control", "bola"}},
	{"transport", []string{"tls", "ssl", "header", "csp", "cors", "hsts", "redirect", "cookie"}},
	{"info", []string{"disclose", "expose", "leak", "version", "info", "enum", "directory", "backup", "git"}},
}

// classifyMechanism maps an objective onto the mechanism vocabulary.
func classifyMechanism(objective string) string {
	o := " " + strings.ToLower(objective) + " "
	for _, m := range mechanismKeywords {
		for _, k := range m.keys {
			if strings.Contains(o, k) {
				return m.mech
			}
		}
	}
	return "info"
}

// Frontier is the campaign's target-shaped coverage matrix.
type Frontier struct {
	// mu guards the matrix: workers cover cells on completion while the
	// planner loop reads the open cells for its case file concurrently.
	mu sync.Mutex
	// Seedable: the engine writes cells from intents and closes them from
	// evidence; the operator waives stuck ones through the same engine
	// handle as the intent ledger.
	cells map[string]*FrontierCell
	order []string
}

// NewFrontier builds an empty matrix.
func NewFrontier() *Frontier { return &Frontier{cells: map[string]*FrontierCell{}} }

// frontierSurface is the surface an objective names. The engine annotates an
// environment retry "(retry n/m)"; it is the same ground, so the same cell.
func frontierSurface(objective string) string {
	surface := strings.TrimSpace(retryBaseObjective(objective))
	if len(surface) > 80 {
		surface = surface[:80]
	}
	return surface
}

// SeedFromIntent adds the cells an intent's plan names: the host the
// intent acts on (explicit or the task target) × the mechanism its
// objective claims × the objective line as the surface. Idempotent by
// key - a re-proposed objective hits the same cell.
func (f *Frontier) SeedFromIntent(in *core.Intent, targetHost string) {
	if f == nil || in == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if host == "" {
		host = targetHost
	}
	if host == "" {
		return
	}
	surface := frontierSurface(in.Objective)
	key := frontierKeyAuth(host, classifyMechanism(in.Objective), surface, in.AuthContext)
	if _, ok := f.cells[key]; ok {
		return
	}
	if len(f.cells) >= frontierMaxCells {
		return // bounded: a runaway planner cannot grow the matrix forever
	}
	f.cells[key] = &FrontierCell{ID: fmt.Sprintf("c%d", len(f.order)+1), Host: host, Mechanism: classifyMechanism(in.Objective),
		Surface: surface, Auth: strings.ToLower(strings.TrimSpace(in.AuthContext)), State: CellUntested}
	f.order = append(f.order, key)
}

// Cover closes a cell with its evidence line. Unknown keys are ignored:
// only a seeded cell can be covered.
func (f *Frontier) Cover(host, mechanism, surface, outcome string) {
	f.coverAuth(host, mechanism, surface, "", outcome)
}

// coverAuth closes an auth-dimensioned cell (M1). The auth parameter must
// match how SeedFromIntent keyed the cell (in.AuthContext); the empty auth
// keys the legacy auth-blind cell.
func (f *Frontier) coverAuth(host, mechanism, surface, auth, outcome string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := frontierKeyAuth(host, mechanism, surface, auth)
	cell, ok := f.cells[key]
	if !ok || cell.State != CellUntested {
		return
	}
	cell.State = CellCovered
	cell.Outcome = strings.TrimSpace(outcome)
}

// CoverForIntent closes the cell the intent seeded when its pass produced
// evidence - a finding (any verdict: a suspected finding IS evidence the
// cell was worked) or a scoped fact. The outcome line is code-derived.
func (f *Frontier) CoverForIntent(in *core.Intent, targetHost, evidence string) {
	if f == nil || in == nil {
		return
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if host == "" {
		host = targetHost
	}
	surface := frontierSurface(in.Objective)
	f.coverAuth(host, classifyMechanism(in.Objective), surface, in.AuthContext, evidence)
}

// Waive marks a cell as the operator's conscious skip.
func (f *Frontier) Waive(key string) error {
	if f == nil {
		return errFrontier("coverage: no frontier for this run")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cell, ok := f.cells[key]
	if !ok {
		return errFrontier("coverage: unknown frontier cell " + key)
	}
	if cell.State != CellUntested {
		return errFrontier("coverage: frontier cell " + key + " is already " + cell.State)
	}
	cell.State = CellFrontierWaived
	return nil
}

// WaiveWithReason records the planner's conscious skip of one open cell. The
// reason must be specific to the cell: a near-copy of another waiver's reason
// is refused, by the same containment check record_coverage applies.
func (f *Frontier) WaiveWithReason(ref, reason string) error {
	if f == nil {
		return errFrontier("no frontier for this run")
	}
	ref, reason = strings.TrimSpace(ref), strings.TrimSpace(reason)
	f.mu.Lock()
	defer f.mu.Unlock()
	cell := f.cells[ref]
	for _, c := range f.cells {
		if cell == nil && strings.EqualFold(c.ID, ref) {
			cell = c
		}
	}
	switch {
	case cell == nil:
		return errFrontier("unknown cell " + truncateStr(ref, 40))
	case cell.State != CellUntested:
		return errFrontier("cell " + cell.ID + " is already " + cell.State)
	case knowledge.WaiveReasonIsVacuous(reason):
		return errFrontier("cell " + cell.ID + " needs a reason")
	}
	for _, c := range f.cells {
		if c.WaiveReason != "" && knowledge.WaiveReasonsOverlap(reason, c.WaiveReason) {
			return errFrontier("the reason for cell " + cell.ID + " repeats cell " + c.ID + "'s - give a cell-specific reason")
		}
	}
	cell.State, cell.WaiveReason = CellFrontierWaived, reason
	return nil
}

// Key returns the cell key for a host/mechanism/surface, for the waive API.
func (f *Frontier) Key(host, mechanism, surface string) string {
	return frontierKey(host, mechanism, surface)
}

// KeyAuth returns the auth-dimensioned cell key (M1), for the waive API on
// cells seeded with a non-default auth context.
func (f *Frontier) KeyAuth(host, mechanism, surface, auth string) string {
	return frontierKeyAuth(host, mechanism, surface, auth)
}

type errFrontier string

func (e errFrontier) Error() string { return string(e) }

// Cells returns the matrix in seed order.
func (f *Frontier) Cells() []FrontierCell {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FrontierCell, 0, len(f.order))
	for _, k := range f.order {
		out = append(out, *f.cells[k])
	}
	return out
}

// OpenCells lists the unwaived, uncovered cells.
func (f *Frontier) OpenCells() []FrontierCell {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []FrontierCell
	for _, k := range f.order {
		if f.cells[k].State == CellUntested {
			out = append(out, *f.cells[k])
		}
	}
	return out
}

// TopUncovered renders the uncovered cells for the case file: bounded,
// deterministic order (seed order, then host/mechanism for stability).
func (f *Frontier) TopUncovered() []FrontierCell {
	open := f.OpenCells()
	sort.SliceStable(open, func(i, j int) bool {
		if open[i].Host != open[j].Host {
			return open[i].Host < open[j].Host
		}
		return open[i].Mechanism < open[j].Mechanism
	})
	if len(open) > frontierTopUncovered {
		open = open[:frontierTopUncovered]
	}
	return open
}

// ---- engine wiring -------------------------------------------------------

// seedFrontier registers the cells a newly queued intent commits to.
func (e *Engine) seedFrontier(in *core.Intent) {
	if e.deps.Frontier == nil || in == nil {
		return
	}
	e.deps.Frontier.SeedFromIntent(in, e.targetHost())
}

// targetHost is the task target's hostname (the matrix's default host).
func (e *Engine) targetHost() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil {
		return ""
	}
	return normalizeHost(e.task.Target)
}

// coverFrontier closes an intent's cell when its completion produced
// evidence: a finding or a recorded fact. Called from the completion path
// with what the pass actually wrote.
func (e *Engine) coverFrontier(in *core.Intent, summary string) {
	if e.deps.Frontier == nil || in == nil {
		return
	}
	e.deps.Frontier.CoverForIntent(in, e.targetHost(), summary)
}

// openFrontier snapshots the open unwaived cells for the finish gate.
func (e *Engine) openFrontier() []FrontierCell {
	if e.deps.Frontier == nil {
		return nil
	}
	return e.deps.Frontier.OpenCells()
}

// frontierGate decides whether a finish may close the campaign (true) or
// is bounced back to the planner (false). A finish with open unwaived
// cells is bounced - feedback, never a veto: the view carries the
// rejection banner and the case file lists the cells, so the model plans
// them or repeats the finish with accept. Termination stays guaranteed:
// after frontierMaxBounces repeated rejections of the SAME open count,
// the next finish stands (recorded); a model that responds by covering
// cells resets the count; and a bounce that goes UNANSWERED (the next
// decision is a noop on an empty queue) closes with the bounced finish.
func (e *Engine) frontierGate(ctx context.Context, accept bool, via string) bool {
	if e.deps.Frontier == nil {
		return true
	}
	open := e.openFrontier()
	if len(open) == 0 || accept {
		e.mu.Lock()
		e.bouncedFinish = ""
		e.finishBounced = false
		e.mu.Unlock()
		return true
	}
	e.mu.Lock()
	bounces := e.frontierBounces
	lastOpen := e.frontierBounceOpen
	if len(open) != lastOpen {
		// The model responded (cells covered/waived/new): fresh chance.
		bounces = 0
		e.frontierBounces = 0
	}
	e.mu.Unlock()
	if bounces >= frontierMaxBounces {
		e.planTrace(ctx, "plan", map[string]any{
			"action": "finish", "via": via,
			"reason": "frontier cells consciously skipped after repeated rejections",
		})
		return true
	}
	e.mu.Lock()
	e.finishBounced = true
	e.frontierBounces = bounces + 1
	e.frontierBounceOpen = len(open)
	e.mu.Unlock()
	e.planTrace(ctx, "finish_rejected", map[string]any{
		"open_cells": len(open),
		"bounce":     bounces + 1,
		"via":        via,
		"reason":     "open unwaived frontier cells - plan them or finish with accept:true",
	})
	e.wakePlanner()
	return false
}

// finishCellsListed bounds the open cells one finish refusal lists.
const finishCellsListed = 20

// strictFinishGate is the closed-loop chassis's frontier gate. A finish with
// open cells is refused at least once, so the planner has read the list, and
// after that each open cell needs its own waiver reason. It returns the
// refusal ("" = the finish may proceed) and how many cells this call waived.
//
// inFlight holds the keys of cells whose work has not finished; they are
// not held against a finish that will wait for them.
//
// Unlike frontierGate there is no "stands after N bounces" escape: the
// reject guard ends a planner that never answers, and closes the campaign as
// refused instead of letting repetition pass for a decision.
func (e *Engine) strictFinishGate(ctx context.Context, waivers []FrontierWaiver, inFlight map[string]bool) (string, int) {
	if e.deps.Frontier == nil {
		return "", 0
	}
	e.mu.Lock()
	seen := e.finishBounced
	e.mu.Unlock()
	waived := 0
	var bad []string
	if seen {
		for _, w := range waivers {
			if err := e.deps.Frontier.WaiveWithReason(w.Cell, w.Reason); err != nil {
				bad = append(bad, err.Error())
				continue
			}
			waived++
		}
	}
	var open []FrontierCell
	for _, c := range e.openFrontier() {
		if !inFlight[frontierKeyAuth(c.Host, c.Mechanism, c.Surface, c.Auth)] {
			open = append(open, c)
		}
	}
	if len(open) == 0 {
		e.mu.Lock()
		e.finishBounced = false
		e.mu.Unlock()
		return "", waived
	}
	e.mu.Lock()
	e.finishBounced = true
	e.mu.Unlock()
	e.planTrace(ctx, "finish_rejected", map[string]any{
		"open_cells": len(open), "waived_cells": waived, "via": "planner finish",
		"reason": "open unwaived frontier cells - plan them or waive each with a reason",
	})
	var b strings.Builder
	fmt.Fprintf(&b, "finish left %d open coverage cell(s). Plan them, or repeat finish with \"waive\" giving each cell its own reason. Open: ", len(open))
	for i, c := range open {
		if i == finishCellsListed {
			fmt.Fprintf(&b, "; and %d more", len(open)-i)
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s = %s %s %q", c.ID, orDash(c.Host), c.Mechanism, truncateStr(c.Surface, 60))
		if c.Auth != "" && c.Auth != "default" {
			b.WriteString(" as " + c.Auth)
		}
	}
	if len(bad) > 0 {
		b.WriteString(". Waivers refused: " + strings.Join(bad, "; "))
	}
	return b.String(), waived
}

// inFlightCells returns the frontier keys of the view's unfinished intents.
func (e *Engine) inFlightCells(view *PlanView) map[string]bool {
	out := map[string]bool{}
	for i := range view.Intents {
		in := &view.Intents[i]
		if in.State != core.IntentPending && in.State != core.IntentClaimed {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(in.Host))
		if host == "" {
			host = e.targetHost()
		}
		surface := frontierSurface(in.Objective)
		out[frontierKeyAuth(host, classifyMechanism(in.Objective), surface, in.AuthContext)] = true
	}
	return out
}

// plannerWaivedCells lists the cells the planner skipped, with its reasons.
func (e *Engine) plannerWaivedCells() []map[string]string {
	var out []map[string]string
	for _, c := range e.deps.Frontier.Cells() {
		if c.WaiveReason != "" {
			out = append(out, map[string]string{"cell": c.ID, "host": c.Host,
				"mechanism": c.Mechanism, "surface": c.Surface, "reason": c.WaiveReason})
		}
	}
	return out
}
