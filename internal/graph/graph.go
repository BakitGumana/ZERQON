// Package graph owns the v2 dual graph: the task-local exploration graph
// (goals, intents, facts, findings, hints) and the shared asset graph
// (companies, domains, services, apps, endpoints).
//
// The package has one hard rule: agents submit raw observations, never
// canonical nodes. Asset kind, parent and dedup key are computed here, by the
// program, so two workers cannot create two spellings of the same asset.
package graph

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// ErrNotFound is returned when a task, goal or asset does not exist.
var ErrNotFound = errors.New("graph: not found")

// AssetCandidate is the program-computed shape of an asset. Agents never
// submit this directly; Observe() derives it from a raw string.
type AssetCandidate struct {
	CompanyID      string
	Kind           core.AssetKind
	Key            string
	Value          string
	ParentDedupKey string
}

// Store is the persistence contract for both graphs, traces and the
// hypothesis ledger. The Postgres implementation lives in storage; the
// in-memory implementation exists for tests and offline development.
type Store interface {
	CreateTask(ctx context.Context, task *core.Task) error
	GetTask(ctx context.Context, id string) (*core.Task, error)
	ListTasks(ctx context.Context, limit int) ([]core.Task, error)
	SetTaskStatus(ctx context.Context, id string, status core.TaskStatus, reason core.TerminalReason) error
	// SetTaskGoal rewrites the task's goal (mid-run steering: the operator
	// sharpens or repoints a live campaign).
	SetTaskGoal(ctx context.Context, id string, goal string) error
	// UpdateTaskSpend records what the task has used and the budget it ran
	// under. Absolute values, not increments.
	UpdateTaskSpend(ctx context.Context, id string, tokensUsed int64, turnsUsed int, budgetTokens int64) error
	DeleteTask(ctx context.Context, id string) error

	AddGoal(ctx context.Context, goal *core.Goal) error
	ProveGoal(ctx context.Context, taskID, goalID string) error
	ListGoals(ctx context.Context, taskID string) ([]core.Goal, error)

	AddNode(ctx context.Context, node *core.ExplorationNode) error
	AddEdge(ctx context.Context, edge *core.ExplorationEdge) error
	ListNodes(ctx context.Context, taskID string) ([]core.ExplorationNode, error)
	ListEdges(ctx context.Context, taskID string) ([]core.ExplorationEdge, error)
	// UpdateNodeStatus keeps an exploration node's status honest (the
	// Surface's Work lane reads it): intent nodes spawn "pending" and are
	// updated to the queue's terminal state.
	UpdateNodeStatus(ctx context.Context, taskID, nodeID, status string) error

	UpsertAsset(ctx context.Context, candidate AssetCandidate) (*core.GraphAsset, bool, error)
	// AssetByDedup is the dry-run half of the corpus import: existence by
	// dedup key, so a preview never writes. graph.ErrNotFound = absent.
	AssetByDedup(ctx context.Context, dedup string) (*core.GraphAsset, error)
	ListAssets(ctx context.Context, companyID string) ([]core.GraphAsset, error)
	ListCompanies(ctx context.Context) ([]core.Company, error)
	LinkAnchor(ctx context.Context, nodeID, assetID string) error
	ListAnchors(ctx context.Context, taskID string) (map[string][]string, error)

	UpsertCoverage(ctx context.Context, entry *core.CoverageEntry) error
	ListCoverage(ctx context.Context, taskID string) ([]core.CoverageEntry, error)

	// Mutation leases: per-host exclusivity for mutating intents.
	AcquireMutationLease(ctx context.Context, lease *core.MutationLease, now time.Time) (bool, error)
	ReleaseMutationLease(ctx context.Context, taskID, host, intentID, owner string) error
	ListMutationLeases(ctx context.Context, taskID string, now time.Time) ([]core.MutationLease, error)

	// Mutation audit log: durable state-changing executions, newest first.
	AddMutation(ctx context.Context, m *core.MutationRecord) error
	ListMutations(ctx context.Context, taskID string, limit int) ([]core.MutationRecord, error)

	AddTrace(ctx context.Context, trace *core.Trace) error
	ListTraces(ctx context.Context, taskID string, limit int) ([]core.Trace, error)
	// ListIntentTraces returns one intent's newest traces of the given kinds
	// (no kinds = all), newest first.
	ListIntentTraces(ctx context.Context, taskID, intentID string, limit int, kinds ...string) ([]core.Trace, error)
	SearchTraces(ctx context.Context, taskID, query string, limit int) ([]core.Trace, error)

	AddHypothesis(ctx context.Context, h *core.Hypothesis) error
	SetHypothesisStatus(ctx context.Context, id string, status core.HypothesisStatus, evidence string) error
	ListHypotheses(ctx context.Context, taskID string) ([]core.Hypothesis, error)

	AddEvent(ctx context.Context, event *core.TaskEvent) error
	ListEvents(ctx context.Context, taskID string, limit int) ([]core.TaskEvent, error)
}

// Service is the write path for both graphs. Every successful state write
// wakes the planner (invariant 3); trace writes are observation records and
// deliberately do NOT wake it (see AddTrace). Reads are pass-through.
type Service struct {
	store Store
	// wakeMu guards wake: a resumed campaign installs a new callback while
	// the previous engine's background writers may still be notifying.
	wakeMu sync.RWMutex
	wake   func(taskID string)
	// traceMu guards lastTrace so AddTrace stamps strictly increasing
	// microsecond timestamps in call order: trace order is the timeline the
	// console renders, and equal timestamps let the random UUID tie-break
	// scramble events.
	traceMu   sync.Mutex
	lastTrace time.Time
}

// New returns a graph service over store. Use SetWake to connect the
// planner's event channel.
func New(store Store) *Service { return &Service{store: store} }

// SetWake installs the planner wake callback. nil disables notifications
// (tests that drive the planner manually still work).
func (s *Service) SetWake(fn func(taskID string)) {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	s.wake = fn
}

func (s *Service) notify(taskID string) {
	s.wakeMu.RLock()
	wake := s.wake
	s.wakeMu.RUnlock()
	if wake != nil { // called unlocked: the callback may write to the graph
		wake(taskID)
	}
}

// Store exposes the underlying repository for the orchestrator's queue and
// lifecycle code.
func (s *Service) Store() Store { return s.store }

// ---- tasks ---------------------------------------------------------------

func (s *Service) CreateTask(ctx context.Context, task *core.Task) error {
	if task.ID == "" {
		task.ID = NewID()
	}
	if task.Status == "" {
		task.Status = core.TaskQueued
	}
	if task.CreatedAt.IsZero() {
		task.CreatedAt = time.Now().UTC()
	}
	return s.store.CreateTask(ctx, task)
}

func (s *Service) Task(ctx context.Context, id string) (*core.Task, error) {
	return s.store.GetTask(ctx, id)
}

// DeleteTask removes a task and everything scoped to it (goals, intents,
// nodes, traces, hypotheses, events, coverage). Shared company assets are
// kept: they belong to the operator's asset map, not to one run.
func (s *Service) DeleteTask(ctx context.Context, id string) error {
	return s.store.DeleteTask(ctx, id)
}

func (s *Service) SetStatus(ctx context.Context, taskID string, status core.TaskStatus, reason core.TerminalReason) error {
	if err := s.store.SetTaskStatus(ctx, taskID, status, reason); err != nil {
		return err
	}
	_ = s.store.AddEvent(ctx, &core.TaskEvent{
		TaskID: taskID,
		Kind:   "task_status",
		Payload: map[string]any{
			"status": string(status),
			"reason": string(reason),
		},
		CreatedAt: time.Now().UTC(),
	})
	s.notify(taskID)
	return nil
}

// UpdateSpend records the task's spend. It is bookkeeping, so unlike the
// other writes it does not wake the planner.
func (s *Service) UpdateSpend(ctx context.Context, taskID string, tokensUsed int64, turnsUsed int, budgetTokens int64) error {
	return s.store.UpdateTaskSpend(ctx, taskID, tokensUsed, turnsUsed, budgetTokens)
}

// SetGoal rewrites the task's goal (mid-run steering): the operator sharpens
// or repoints a live campaign. A successful write wakes the planner, so the
// next decision plans toward the new goal.
func (s *Service) SetGoal(ctx context.Context, taskID, goal string) error {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return errors.New("graph: empty goal")
	}
	if err := s.store.SetTaskGoal(ctx, taskID, goal); err != nil {
		return err
	}
	_ = s.store.AddEvent(ctx, &core.TaskEvent{
		TaskID: taskID,
		Kind:   "task_goal",
		Payload: map[string]any{
			"goal": goal,
		},
		CreatedAt: time.Now().UTC(),
	})
	s.notify(taskID)
	return nil
}

// ---- goals ---------------------------------------------------------------

func (s *Service) AddGoal(ctx context.Context, goal *core.Goal) error {
	if goal.ID == "" {
		goal.ID = NewID()
	}
	if goal.Status == "" {
		goal.Status = core.GoalOpen
	}
	if goal.CreatedAt.IsZero() {
		goal.CreatedAt = time.Now().UTC()
	}
	if err := s.validateGoalDeps(ctx, goal); err != nil {
		return err
	}
	if err := s.store.AddGoal(ctx, goal); err != nil {
		return err
	}
	s.notify(goal.TaskID)
	return nil
}

// validateGoalDeps rejects self-dependencies, unknown ids and cycles before a
// goal reaches the store. The planner is a model, so this is code, not a
// prompt rule: a bad dependency would otherwise strand every dependent goal.
func (s *Service) validateGoalDeps(ctx context.Context, goal *core.Goal) error {
	if len(goal.DependsOn) == 0 {
		return nil
	}
	existing, err := s.store.ListGoals(ctx, goal.TaskID)
	if err != nil {
		return err
	}
	byID := make(map[string]core.Goal, len(existing)+1)
	for _, g := range existing {
		byID[g.ID] = g
	}
	seen := map[string]bool{}
	deps := goal.DependsOn[:0]
	for _, dep := range goal.DependsOn {
		dep = strings.TrimSpace(dep)
		if dep == "" || seen[dep] {
			continue
		}
		seen[dep] = true
		if dep == goal.ID {
			return fmt.Errorf("graph: goal %q depends on itself", goal.ID)
		}
		if _, ok := byID[dep]; !ok {
			return fmt.Errorf("graph: goal %q depends on unknown goal %q", goal.ID, dep)
		}
		deps = append(deps, dep)
	}
	goal.DependsOn = deps
	if len(deps) == 0 {
		return nil
	}
	// Cycle check: follow dependencies from the new goal back through the
	// existing list. Revisiting the new goal means the edge closes a loop.
	state := map[string]int{} // 0 unvisited, 1 on stack, 2 done
	var walk func(id string) error
	walk = func(id string) error {
		if id == goal.ID {
			return fmt.Errorf("graph: goal dependency cycle through %q", goal.ID)
		}
		if state[id] == 1 {
			return fmt.Errorf("graph: goal dependency cycle through %q", id)
		}
		if state[id] == 2 {
			return nil
		}
		state[id] = 1
		if g, ok := byID[id]; ok {
			for _, dep := range g.DependsOn {
				if err := walk(dep); err != nil {
					return err
				}
			}
		}
		state[id] = 2
		return nil
	}
	for _, dep := range deps {
		if err := walk(dep); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ProveGoal(ctx context.Context, taskID, goalID string) error {
	if err := s.store.ProveGoal(ctx, taskID, goalID); err != nil {
		return err
	}
	s.notify(taskID)
	return nil
}

func (s *Service) Goals(ctx context.Context, taskID string) ([]core.Goal, error) {
	return s.store.ListGoals(ctx, taskID)
}

// ---- exploration graph ---------------------------------------------------

// AddNode appends one exploration node. Callers supply task/kind/title; the
// service fills id and time.
func (s *Service) AddNode(ctx context.Context, node *core.ExplorationNode) error {
	if node.ID == "" {
		node.ID = NewID()
	}
	if node.CreatedAt.IsZero() {
		node.CreatedAt = time.Now().UTC()
	}
	if err := s.store.AddNode(ctx, node); err != nil {
		return err
	}
	s.notify(node.TaskID)
	return nil
}

// AddEdge links two existing nodes. The task id must be set by the caller.
func (s *Service) AddEdge(ctx context.Context, edge *core.ExplorationEdge) error {
	if edge.TaskID == "" || edge.Src == "" || edge.Dst == "" || edge.Edge == "" {
		return fmt.Errorf("graph: edge needs task, src, dst and kind")
	}
	if err := s.store.AddEdge(ctx, edge); err != nil {
		return err
	}
	s.notify(edge.TaskID)
	return nil
}

// RecordFact writes a fact node and optionally anchors it to an asset. It is
// the common write-back path for deterministic tool results.
func (s *Service) RecordFact(ctx context.Context, taskID, intentID, title, body, createdBy string, assetIDs ...string) (*core.ExplorationNode, error) {
	n := &core.ExplorationNode{
		TaskID:    taskID,
		Kind:      core.NodeFact,
		Title:     title,
		Body:      body,
		Status:    "recorded",
		CreatedBy: createdBy,
	}
	if err := s.AddNode(ctx, n); err != nil {
		return nil, err
	}
	for _, id := range assetIDs {
		if id == "" {
			continue
		}
		if err := s.store.LinkAnchor(ctx, n.ID, id); err != nil {
			return nil, err
		}
	}
	// A fact derived from an intent is linked to the intent's node when the
	// caller passes an intent id that is also a node id. Task-level facts
	// with no intent origin (the async enrichment pass on legacy callers)
	// attach to the task's root goal node instead, so they never float
	// without a connection. Best-effort: older callers may use a plain UUID.
	if intentID == "" {
		if ns, err := s.store.ListNodes(ctx, taskID); err == nil {
			for _, n := range ns {
				if n.Kind == core.NodeGoal && n.CreatedBy == "engine" {
					intentID = n.ID
					break
				}
			}
		}
	}
	if intentID != "" {
		_ = s.store.AddEdge(ctx, &core.ExplorationEdge{TaskID: taskID, Src: intentID, Dst: n.ID, Edge: core.EdgeYields})
	}
	s.notify(taskID)
	return n, nil
}

// RecordHint writes a hint node: an operator or side-question observation
// that is not yet a fact.
func (s *Service) RecordHint(ctx context.Context, taskID, title, body, createdBy string) (*core.ExplorationNode, error) {
	n := &core.ExplorationNode{
		TaskID:    taskID,
		Kind:      core.NodeHint,
		Title:     title,
		Body:      body,
		Status:    "open",
		CreatedBy: createdBy,
	}
	if err := s.AddNode(ctx, n); err != nil {
		return nil, err
	}
	return n, nil
}

// Nodes and Edges return the task-local exploration graph.
func (s *Service) Nodes(ctx context.Context, taskID string) ([]core.ExplorationNode, error) {
	return s.store.ListNodes(ctx, taskID)
}

// UpdateNodeStatus updates one exploration node's status (no planner wake:
// a status change is bookkeeping, not a write the planner plans on).
func (s *Service) UpdateNodeStatus(ctx context.Context, taskID, nodeID, status string) error {
	return s.store.UpdateNodeStatus(ctx, taskID, nodeID, status)
}

func (s *Service) Edges(ctx context.Context, taskID string) ([]core.ExplorationEdge, error) {
	return s.store.ListEdges(ctx, taskID)
}

// ---- asset graph ---------------------------------------------------------

// Observe accepts a raw observation and computes the canonical asset and its
// parent chain. It returns the asset that was written and whether it is new.
func (s *Service) Observe(ctx context.Context, taskID, companyID, raw string) (*core.GraphAsset, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false, fmt.Errorf("graph: empty observation")
	}
	createdAny := false
	var leaf *core.GraphAsset
	// ComputeAsset returns the leaf first followed by its ancestors.
	candidates, err := ComputeAsset(companyID, raw)
	if err != nil {
		return nil, false, err
	}
	for i := len(candidates) - 1; i >= 0; i-- { // parents first
		asset, created, err := s.store.UpsertAsset(ctx, candidates[i])
		if err != nil {
			return nil, false, err
		}
		if i == 0 {
			leaf = asset
		}
		createdAny = createdAny || created
	}
	if taskID != "" {
		s.notify(taskID)
	}
	return leaf, createdAny, nil
}

func (s *Service) Assets(ctx context.Context, companyID string) ([]core.GraphAsset, error) {
	return s.store.ListAssets(ctx, companyID)
}

func (s *Service) LinkAnchor(ctx context.Context, taskID, nodeID, assetID string) error {
	if err := s.store.LinkAnchor(ctx, nodeID, assetID); err != nil {
		return err
	}
	s.notify(taskID)
	return nil
}

// MarkCoverage records that an asset was exercised by an intent.
func (s *Service) MarkCoverage(ctx context.Context, taskID, assetID, intentID string, state core.CoverageState) error {
	if state == "" {
		state = core.CoverageTested
	}
	err := s.store.UpsertCoverage(ctx, &core.CoverageEntry{
		TaskID:       taskID,
		AssetID:      assetID,
		State:        state,
		LastIntentID: intentID,
		UpdatedAt:    time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	s.notify(taskID)
	return nil
}

// Coverage returns the task's coverage ledger.
func (s *Service) Coverage(ctx context.Context, taskID string) ([]core.CoverageEntry, error) {
	return s.store.ListCoverage(ctx, taskID)
}

// ---- mutation leases -----------------------------------------------------

// AcquireMutationLease claims (or renews, for the same intent+owner) the
// per-host mutation lease. It returns false when another live lease holds
// the host. An expired lease is recycled atomically.
func (s *Service) AcquireMutationLease(ctx context.Context, lease *core.MutationLease) (bool, error) {
	if lease == nil || lease.TaskID == "" || lease.Host == "" || lease.IntentID == "" {
		return false, errors.New("graph: mutation lease needs task, host and intent")
	}
	now := time.Now().UTC()
	if lease.Acquired.IsZero() {
		lease.Acquired = now
	}
	ok, err := s.store.AcquireMutationLease(ctx, lease, now)
	if err != nil {
		return false, err
	}
	if ok {
		s.notify(lease.TaskID)
	}
	return ok, nil
}

// ReleaseMutationLease frees the host lease owned by (intentID, owner). A
// stale owner (or an already-released/expired lease) is an idempotent no-op.
func (s *Service) ReleaseMutationLease(ctx context.Context, taskID, host, intentID, owner string) error {
	if taskID == "" || host == "" {
		return nil
	}
	if err := s.store.ReleaseMutationLease(ctx, taskID, host, intentID, owner); err != nil {
		return err
	}
	s.notify(taskID)
	return nil
}

// MutationLeases returns the task's live (unexpired) mutation leases.
func (s *Service) MutationLeases(ctx context.Context, taskID string) ([]core.MutationLease, error) {
	return s.store.ListMutationLeases(ctx, taskID, time.Now().UTC())
}

// MutationLeaseHeldByOther reports whether another live lease holds host for
// the task. Store errors report false: this is only the claim gate's hint, and
// AcquireMutationLease decides whether a mutating pass may run.
func (s *Service) MutationLeaseHeldByOther(ctx context.Context, taskID, host, intentID string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	leases, err := s.MutationLeases(ctx, taskID)
	if err != nil {
		return false
	}
	for _, l := range leases {
		if strings.ToLower(strings.TrimSpace(l.Host)) == host && l.IntentID != intentID {
			return true
		}
	}
	return false
}

// ---- mutation audit log --------------------------------------------------

// RecordMutation appends one state-changing execution to the task's durable
// mutation ledger. Like traces, mutations are observations for the operator,
// report and next planner wake, so they do not wake the planner themselves:
// a long mutating pass must not trigger competing planning mid-flight.
func (s *Service) RecordMutation(ctx context.Context, m *core.MutationRecord) error {
	if m == nil || m.TaskID == "" || m.Tool == "" {
		return errors.New("graph: mutation needs task and tool")
	}
	if m.ID == "" {
		m.ID = NewID()
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	} else {
		m.CreatedAt = m.CreatedAt.UTC()
	}
	return s.store.AddMutation(ctx, m)
}

// Mutations returns the task's mutation ledger, newest first. limit <= 0
// returns the whole ledger.
func (s *Service) Mutations(ctx context.Context, taskID string, limit int) ([]core.MutationRecord, error) {
	return s.store.ListMutations(ctx, taskID, limit)
}

// ---- traces + hypotheses -------------------------------------------------

// AddTrace appends one worker/planner/policy transcript line. Traces are
// observations, not plan inputs, so this write never wakes the planner: a
// planner flushing its own decisions or a policy gate writing a tool trace
// would otherwise re-wake the planner mid-decision (the self-wake spiral
// that forced the old buffered plan-trace workaround).
//
// CreatedAt is stamped here when absent, and always normalized to a strictly
// increasing microsecond timestamp in call order. PostgreSQL keeps trace
// timestamps at microsecond precision, so enforcing uniqueness here makes
// the memory and Postgres newest-first orderings agree even for rapid bursts.
func (s *Service) AddTrace(ctx context.Context, trace *core.Trace) error {
	if trace.ID == "" {
		trace.ID = NewID()
	}
	s.stampTraceTime(trace)
	if err := s.store.AddTrace(ctx, trace); err != nil {
		return err
	}
	return nil
}

// stampTraceTime assigns CreatedAt if needed and guarantees this trace sorts
// strictly after the previous one, no matter how close the two writes are.
func (s *Service) stampTraceTime(trace *core.Trace) {
	now := trace.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	now = now.Truncate(time.Microsecond)
	s.traceMu.Lock()
	if !now.After(s.lastTrace) {
		now = s.lastTrace.Add(time.Microsecond)
	}
	s.lastTrace = now
	s.traceMu.Unlock()
	trace.CreatedAt = now
}

func (s *Service) Traces(ctx context.Context, taskID string, limit int) ([]core.Trace, error) {
	return s.store.ListTraces(ctx, taskID, limit)
}

// IntentTraces returns one intent's newest traces of the given kinds, newest
// first. Parallel passes write thousands of rows, so a task-wide window can
// miss an intent entirely.
func (s *Service) IntentTraces(ctx context.Context, taskID, intentID string, limit int, kinds ...string) ([]core.Trace, error) {
	return s.store.ListIntentTraces(ctx, taskID, intentID, limit, kinds...)
}

// SearchTraces lets a worker read across other workers' transcripts without
// receiving their intent lease.
func (s *Service) SearchTraces(ctx context.Context, taskID, query string, limit int) ([]core.Trace, error) {
	return s.store.SearchTraces(ctx, taskID, query, limit)
}

func (s *Service) AddHypothesis(ctx context.Context, h *core.Hypothesis) error {
	if h.ID == "" {
		h.ID = NewID()
	}
	now := time.Now().UTC()
	if h.Status == "" {
		h.Status = core.HypothesisOpen
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	h.UpdatedAt = now
	if err := s.store.AddHypothesis(ctx, h); err != nil {
		return err
	}
	s.notify(h.TaskID)
	return nil
}

func (s *Service) SetHypothesis(ctx context.Context, taskID, id string, status core.HypothesisStatus, evidence string) error {
	if err := s.store.SetHypothesisStatus(ctx, id, status, evidence); err != nil {
		return err
	}
	s.notify(taskID)
	return nil
}

func (s *Service) Hypotheses(ctx context.Context, taskID string) ([]core.Hypothesis, error) {
	return s.store.ListHypotheses(ctx, taskID)
}

// ---- overview ------------------------------------------------------------

// Overview is the planner's read model: enough state to decide without
// reading the whole database. The engine adds queue state before calling the
// planner.
type Overview struct {
	Task       *core.Task             `json:"task"`
	Goals      []core.Goal            `json:"goals"`
	Nodes      []core.ExplorationNode `json:"nodes"`
	Edges      []core.ExplorationEdge `json:"edges"`
	Assets     []core.GraphAsset      `json:"assets"`
	Coverage   []core.CoverageEntry   `json:"coverage"`
	Hypotheses []core.Hypothesis      `json:"hypotheses"`
	Traces     []core.Trace           `json:"traces"`
	Counts     Counts                 `json:"counts"`
}

// Counts is the cheap summary rendered on the console.
type Counts struct {
	Goals      int `json:"goals"`
	OpenGoals  int `json:"open_goals"`
	Nodes      int `json:"nodes"`
	Assets     int `json:"assets"`
	Tested     int `json:"tested"`
	Untested   int `json:"untested"`
	Hypotheses int `json:"hypotheses"`
}

// Overview reads the task's graph. companyID may be empty (the task's
// company is used when available).
func (s *Service) Overview(ctx context.Context, taskID string) (*Overview, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	companyID := ""
	if task != nil {
		companyID = task.CompanyID
	}
	goals, err := s.store.ListGoals(ctx, taskID)
	if err != nil {
		return nil, err
	}
	nodes, err := s.store.ListNodes(ctx, taskID)
	if err != nil {
		return nil, err
	}
	edges, err := s.store.ListEdges(ctx, taskID)
	if err != nil {
		return nil, err
	}
	assets, err := s.store.ListAssets(ctx, companyID)
	if err != nil {
		return nil, err
	}
	coverage, err := s.store.ListCoverage(ctx, taskID)
	if err != nil {
		return nil, err
	}
	hyps, err := s.store.ListHypotheses(ctx, taskID)
	if err != nil {
		return nil, err
	}
	traces, err := s.store.ListTraces(ctx, taskID, 20)
	if err != nil {
		return nil, err
	}
	ov := &Overview{
		Task:       task,
		Goals:      goals,
		Nodes:      nodes,
		Edges:      edges,
		Assets:     assets,
		Coverage:   coverage,
		Hypotheses: hyps,
		Traces:     traces,
	}
	ov.Counts = Counts{
		Goals:      len(goals),
		Nodes:      len(nodes),
		Assets:     len(assets),
		Hypotheses: len(hyps),
	}
	for _, g := range goals {
		if g.Status == core.GoalOpen {
			ov.Counts.OpenGoals++
		}
	}
	for _, c := range coverage {
		switch c.State {
		case core.CoverageTested:
			ov.Counts.Tested++
		case core.CoverageUntested:
			ov.Counts.Untested++
		}
	}
	return ov, nil
}

// ---- helpers -------------------------------------------------------------

// NewID returns a random UUIDv4-shaped identifier without pulling a UUID
// dependency into the hot path.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand is effectively infallible on supported platforms; fall
		// back to the timestamp so a failure cannot return an empty key.
		return fmt.Sprintf("t%x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}

// sortRecent sorts traces newest-first without mutating the caller's slice.
// Ties break by ID descending, matching the PostgreSQL query's
// `ORDER BY created_at DESC, id DESC` (normal service writes are unique to
// the microsecond anyway).
func sortRecent(in []core.Trace) []core.Trace {
	out := append([]core.Trace(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}
