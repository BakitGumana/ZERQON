package graph

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// MemoryStore is the in-memory Store used by tests and the offline engine.
// It is safe for concurrent use; returned values are copies.
type MemoryStore struct {
	mu          sync.RWMutex
	tasks       map[string]*core.Task
	goals       map[string][]*core.Goal
	nodes       map[string][]*core.ExplorationNode
	edges       map[string][]*core.ExplorationEdge
	assets      map[string]*core.GraphAsset // dedup key -> asset
	anchors     map[string]map[string]bool  // node id -> asset ids
	coverage    map[string]map[string]*core.CoverageEntry
	traces      map[string][]*core.Trace
	hypotheses  map[string][]*core.Hypothesis
	events      map[string][]*core.TaskEvent
	eventNextID int64
	// mutationLeases maps task -> host -> lease.
	mutationLeases map[string]map[string]*core.MutationLease
	// mutations maps task -> mutation audit rows in append order.
	mutations map[string][]*core.MutationRecord
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tasks:          map[string]*core.Task{},
		goals:          map[string][]*core.Goal{},
		nodes:          map[string][]*core.ExplorationNode{},
		edges:          map[string][]*core.ExplorationEdge{},
		assets:         map[string]*core.GraphAsset{},
		anchors:        map[string]map[string]bool{},
		coverage:       map[string]map[string]*core.CoverageEntry{},
		traces:         map[string][]*core.Trace{},
		hypotheses:     map[string][]*core.Hypothesis{},
		events:         map[string][]*core.TaskEvent{},
		mutationLeases: map[string]map[string]*core.MutationLease{},
		mutations:      map[string][]*core.MutationRecord{},
	}
}

// ---- tasks ---------------------------------------------------------------

func (m *MemoryStore) CreateTask(ctx context.Context, task *core.Task) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *task
	m.tasks[task.ID] = &cp
	return nil
}

func (m *MemoryStore) GetTask(ctx context.Context, id string) (*core.Task, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (m *MemoryStore) ListTasks(ctx context.Context, limit int) ([]core.Task, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, *t)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) SetTaskGoal(ctx context.Context, id string, goal string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return ErrNotFound
	}
	t.Goal = strings.TrimSpace(goal)
	return nil
}

func (m *MemoryStore) UpdateTaskSpend(ctx context.Context, id string, tokensUsed int64, turnsUsed int, budgetTokens int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return ErrNotFound
	}
	t.TokensUsed, t.TurnsUsed, t.BudgetTokens = tokensUsed, turnsUsed, budgetTokens
	return nil
}

func (m *MemoryStore) SetTaskStatus(ctx context.Context, id string, status core.TaskStatus, reason core.TerminalReason) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return ErrNotFound
	}
	t.Status = status
	t.TerminalReason = reason
	now := time.Now().UTC()
	if status == core.TaskRunning && t.StartedAt.IsZero() {
		t.StartedAt = now
	}
	if (status == core.TaskDone || status == core.TaskFailed || status == core.TaskCancelled) && t.FinishedAt.IsZero() {
		t.FinishedAt = now
	}
	return nil
}

// DeleteTask drops the task and every per-task collection. Anchor entries
// for the task's nodes go too (they hang off node ids); shared assets stay.
func (m *MemoryStore) DeleteTask(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return ErrNotFound
	}
	delete(m.tasks, id)
	delete(m.goals, id)
	delete(m.edges, id)
	delete(m.coverage, id)
	delete(m.traces, id)
	delete(m.hypotheses, id)
	delete(m.events, id)
	delete(m.mutationLeases, id)
	delete(m.mutations, id)
	for _, n := range m.nodes[id] {
		delete(m.anchors, n.ID)
	}
	delete(m.nodes, id)
	return nil
}

// ---- goals ---------------------------------------------------------------

func (m *MemoryStore) AddGoal(ctx context.Context, goal *core.Goal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *goal
	m.goals[goal.TaskID] = append(m.goals[goal.TaskID], &cp)
	return nil
}

func (m *MemoryStore) ProveGoal(ctx context.Context, taskID, goalID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.goals[taskID] {
		if g.ID == goalID {
			g.Status = core.GoalProved
			g.FinishedAt = time.Now().UTC()
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) ListGoals(ctx context.Context, taskID string) ([]core.Goal, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.Goal, 0, len(m.goals[taskID]))
	for _, g := range m.goals[taskID] {
		out = append(out, *g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ---- exploration graph ---------------------------------------------------

func (m *MemoryStore) AddNode(ctx context.Context, node *core.ExplorationNode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *node
	m.nodes[node.TaskID] = append(m.nodes[node.TaskID], &cp)
	return nil
}

func (m *MemoryStore) UpdateNodeStatus(ctx context.Context, taskID, nodeID, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes[taskID] {
		if n.ID == nodeID {
			n.Status = status
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) AddEdge(ctx context.Context, edge *core.ExplorationEdge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.edges[edge.TaskID] {
		if e.Src == edge.Src && e.Dst == edge.Dst && e.Edge == edge.Edge {
			return nil // idempotent
		}
	}
	cp := *edge
	m.edges[edge.TaskID] = append(m.edges[edge.TaskID], &cp)
	return nil
}

func (m *MemoryStore) ListNodes(ctx context.Context, taskID string) ([]core.ExplorationNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.ExplorationNode, 0, len(m.nodes[taskID]))
	for _, n := range m.nodes[taskID] {
		out = append(out, *n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) ListEdges(ctx context.Context, taskID string) ([]core.ExplorationEdge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.ExplorationEdge, 0, len(m.edges[taskID]))
	for _, e := range m.edges[taskID] {
		out = append(out, *e)
	}
	return out, nil
}

// ---- asset graph ---------------------------------------------------------

func (m *MemoryStore) UpsertAsset(ctx context.Context, candidate AssetCandidate) (*core.GraphAsset, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dedup := candidate.dedup()
	if existing, ok := m.assets[dedup]; ok {
		existing.Value = candidate.Value
		cp := *existing
		return &cp, false, nil
	}
	now := time.Now().UTC()
	asset := &core.GraphAsset{
		ID:        NewID(),
		CompanyID: candidate.CompanyID,
		Kind:      candidate.Kind,
		Key:       candidate.Key,
		Value:     candidate.Value,
		DedupKey:  dedup,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if candidate.ParentDedupKey != "" {
		if parent, ok := m.assets[candidate.ParentDedupKey]; ok {
			asset.ParentID = parent.ID
		}
	}
	m.assets[dedup] = asset
	cp := *asset
	return &cp, true, nil
}

// AssetByDedup is the corpus import's dry-run lookup.
func (m *MemoryStore) AssetByDedup(_ context.Context, dedup string) (*core.GraphAsset, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if a, ok := m.assets[dedup]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListCompanies(_ context.Context) ([]core.Company, error) {
	// the memory twin has no company table: tests seed assets directly
	return nil, nil
}

func (m *MemoryStore) ListAssets(ctx context.Context, companyID string) ([]core.GraphAsset, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.GraphAsset, 0, len(m.assets))
	for _, a := range m.assets {
		if companyID != "" && a.CompanyID != companyID {
			continue
		}
		out = append(out, *a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (m *MemoryStore) LinkAnchor(ctx context.Context, nodeID, assetID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.anchors[nodeID] == nil {
		m.anchors[nodeID] = map[string]bool{}
	}
	m.anchors[nodeID][assetID] = true
	return nil
}

func (m *MemoryStore) ListAnchors(ctx context.Context, taskID string) (map[string][]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string][]string{}
	for _, n := range m.nodes[taskID] {
		for id := range m.anchors[n.ID] {
			out[n.ID] = append(out[n.ID], id)
		}
	}
	return out, nil
}

func (m *MemoryStore) UpsertCoverage(ctx context.Context, entry *core.CoverageEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coverage[entry.TaskID] == nil {
		m.coverage[entry.TaskID] = map[string]*core.CoverageEntry{}
	}
	cp := *entry
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	m.coverage[entry.TaskID][entry.AssetID] = &cp
	return nil
}

func (m *MemoryStore) ListCoverage(ctx context.Context, taskID string) ([]core.CoverageEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.CoverageEntry, 0, len(m.coverage[taskID]))
	for _, c := range m.coverage[taskID] {
		out = append(out, *c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].AssetID < out[j].AssetID })
	return out, nil
}

// ---- mutation leases -----------------------------------------------------

func (m *MemoryStore) AcquireMutationLease(ctx context.Context, lease *core.MutationLease, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byHost := m.mutationLeases[lease.TaskID]
	if byHost == nil {
		byHost = map[string]*core.MutationLease{}
		m.mutationLeases[lease.TaskID] = byHost
	}
	if existing, ok := byHost[lease.Host]; ok && !existing.Expires.IsZero() && existing.Expires.After(now) {
		// Only the same intent+owner may renew a live lease.
		if existing.IntentID != lease.IntentID || existing.Owner != lease.Owner {
			return false, nil
		}
	}
	cp := *lease
	byHost[lease.Host] = &cp
	return true, nil
}

func (m *MemoryStore) ReleaseMutationLease(ctx context.Context, taskID, host, intentID, owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	byHost := m.mutationLeases[taskID]
	if byHost == nil {
		return nil
	}
	if existing, ok := byHost[host]; ok {
		if existing.IntentID == intentID && (owner == "" || existing.Owner == owner) {
			delete(byHost, host)
		}
	}
	return nil
}

func (m *MemoryStore) ListMutationLeases(ctx context.Context, taskID string, now time.Time) ([]core.MutationLease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	byHost := m.mutationLeases[taskID]
	out := make([]core.MutationLease, 0, len(byHost))
	for _, l := range byHost {
		if !l.Expires.IsZero() && !l.Expires.After(now) {
			continue // expired: not live
		}
		out = append(out, *l)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Expires.Equal(out[j].Expires) {
			return out[i].Expires.Before(out[j].Expires)
		}
		return out[i].Host < out[j].Host
	})
	return out, nil
}

// ---- mutation audit log --------------------------------------------------

func (m *MemoryStore) AddMutation(ctx context.Context, mut *core.MutationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *mut
	m.mutations[mut.TaskID] = append(m.mutations[mut.TaskID], &cp)
	return nil
}

func (m *MemoryStore) ListMutations(ctx context.Context, taskID string, limit int) ([]core.MutationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := make([]core.MutationRecord, 0, len(m.mutations[taskID]))
	for i := len(m.mutations[taskID]) - 1; i >= 0; i-- { // newest first (append order)
		all = append(all, *m.mutations[taskID][i])
	}
	// Append order is the write order; if timestamps are present, a stable
	// pass keeps ties deterministic and preserves the newest-first intent.
	sort.SliceStable(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// ---- traces + hypotheses -------------------------------------------------

func (m *MemoryStore) AddTrace(ctx context.Context, trace *core.Trace) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *trace
	m.traces[trace.TaskID] = append(m.traces[trace.TaskID], &cp)
	return nil
}

func (m *MemoryStore) ListTraces(ctx context.Context, taskID string, limit int) ([]core.Trace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := make([]core.Trace, 0, len(m.traces[taskID]))
	for _, t := range m.traces[taskID] {
		all = append(all, *t)
	}
	all = sortRecent(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func (m *MemoryStore) ListIntentTraces(ctx context.Context, taskID, intentID string, limit int, kinds ...string) ([]core.Trace, error) {
	all, err := m.ListTraces(ctx, taskID, 0)
	if err != nil {
		return nil, err
	}
	var out []core.Trace
	for _, t := range all {
		if t.IntentID != intentID || (len(kinds) > 0 && !slices.Contains(kinds, t.Kind)) {
			continue
		}
		out = append(out, t)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemoryStore) SearchTraces(ctx context.Context, taskID, query string, limit int) ([]core.Trace, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	all, err := m.ListTraces(ctx, taskID, 0)
	if err != nil {
		return nil, err
	}
	if q == "" {
		if limit > 0 && len(all) > limit {
			all = all[:limit]
		}
		return all, nil
	}
	out := make([]core.Trace, 0, limit)
	for _, t := range all {
		hay := strings.ToLower(t.Role + " " + t.Kind + " " + t.Tool + " " + string(t.Payload))
		if strings.Contains(hay, q) {
			out = append(out, t)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) AddHypothesis(ctx context.Context, h *core.Hypothesis) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *h
	m.hypotheses[h.TaskID] = append(m.hypotheses[h.TaskID], &cp)
	return nil
}

func (m *MemoryStore) SetHypothesisStatus(ctx context.Context, id string, status core.HypothesisStatus, evidence string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, list := range m.hypotheses {
		for _, h := range list {
			if h.ID == id {
				h.Status = status
				if evidence != "" {
					h.Evidence = evidence
				}
				h.UpdatedAt = time.Now().UTC()
				return nil
			}
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) ListHypotheses(ctx context.Context, taskID string) ([]core.Hypothesis, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.Hypothesis, 0, len(m.hypotheses[taskID]))
	for _, h := range m.hypotheses[taskID] {
		out = append(out, *h)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ---- events --------------------------------------------------------------

func (m *MemoryStore) AddEvent(ctx context.Context, event *core.TaskEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.eventNextID++
	cp := *event
	cp.ID = m.eventNextID
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.events[event.TaskID] = append(m.events[event.TaskID], &cp)
	return nil
}

func (m *MemoryStore) ListEvents(ctx context.Context, taskID string, limit int) ([]core.TaskEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := make([]core.TaskEvent, 0, len(m.events[taskID]))
	for _, e := range m.events[taskID] {
		all = append(all, *e)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID > all[j].ID })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}
