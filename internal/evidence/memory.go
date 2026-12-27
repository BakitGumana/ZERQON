package evidence

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
)

// MemoryStore is the in-memory evidence store for tests and the offline
// engine. Values returned are copies.
type MemoryStore struct {
	mu       sync.RWMutex
	findings map[string]*Finding
	byFP     map[string]string // taskID|fingerprint -> finding id
	evidence map[string][]*Evidence
	byEvID   map[string]*Evidence
	assets   map[string][]string // finding id -> asset ids
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		findings: map[string]*Finding{},
		byFP:     map[string]string{},
		evidence: map[string][]*Evidence{},
		byEvID:   map[string]*Evidence{},
		assets:   map[string][]string{},
	}
}

func (m *MemoryStore) AddFinding(ctx context.Context, f *Finding) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fp := f.TaskID + "|" + f.Fingerprint
	if id, ok := m.byFP[fp]; ok {
		existing := m.findings[id]
		existing.Title = f.Title
		existing.Description = f.Description
		// A later report without a fix must not erase a good one, and a
		// catalog/generic fallback must not overwrite authored text.
		if remediationMerge(f.Remediation, f.RemediationSource, existing.Remediation, existing.RemediationSource) {
			existing.Remediation = f.Remediation
			existing.RemediationSource = f.RemediationSource
		}
		existing.Severity = f.Severity
		existing.UpdatedAt = time.Now().UTC()
		return id, false, nil
	}
	if f.ID == "" {
		f.ID = graph.NewID()
	}
	if f.Status == "" {
		f.Status = StatusOpen
	}
	if f.Verdict == "" {
		f.Verdict = VerdictSuspected
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	f.UpdatedAt = f.CreatedAt
	cp := *f
	m.findings[f.ID] = &cp
	m.byFP[fp] = f.ID
	return f.ID, true, nil
}

func (m *MemoryStore) GetFinding(ctx context.Context, id string) (*Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.findings[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *f
	return &cp, nil
}

func (m *MemoryStore) ListFindings(ctx context.Context, taskID string, limit int) ([]Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Finding, 0, len(m.findings))
	for _, f := range m.findings {
		if taskID != "" && f.TaskID != taskID {
			continue
		}
		out = append(out, *f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if sevRank(out[i].Severity) != sevRank(out[j].Severity) {
			return sevRank(out[i].Severity) < sevRank(out[j].Severity)
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) SetFindingVerdict(ctx context.Context, id string, verdict Verdict) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[id]
	if !ok {
		return ErrNotFound
	}
	f.Verdict = verdict
	f.UpdatedAt = time.Now().UTC()
	return nil
}

// SetFindingEvidenceNote replaces a program-owned counterevidence block
// (Phase 2.3/2.4) in the description. Idempotent per kind via the labeled
// prefix marker.
func (m *MemoryStore) SetFindingEvidenceNote(ctx context.Context, id string, kind, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[id]
	if !ok {
		return ErrNotFound
	}
	f.Description = mergeNoteBlock(f.Description, notePrefix(kind), note)
	f.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) SetFindingStatus(ctx context.Context, id string, status Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[id]
	if !ok {
		return ErrNotFound
	}
	f.Status = status
	f.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) LinkAsset(ctx context.Context, findingID, assetID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.assets[findingID] {
		if a == assetID {
			return nil
		}
	}
	m.assets[findingID] = append(m.assets[findingID], assetID)
	return nil
}

func (m *MemoryStore) AddEvidence(ctx context.Context, e *Evidence) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.ID == "" {
		e.ID = graph.NewID()
	}
	if e.VerifyStatus == "" {
		e.VerifyStatus = VerifyUnverified
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	cp := *e
	m.evidence[e.FindingID] = append(m.evidence[e.FindingID], &cp)
	m.byEvID[e.ID] = &cp
	return nil
}

func (m *MemoryStore) GetEvidence(ctx context.Context, id string) (*Evidence, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.byEvID[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *e
	return &cp, nil
}

func (m *MemoryStore) ListEvidence(ctx context.Context, findingID string) ([]Evidence, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Evidence, 0, len(m.evidence[findingID]))
	for _, e := range m.evidence[findingID] {
		out = append(out, *e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// BoundTrafficIDs returns every traffic id an evidence row references (the
// retention sweeper's protection set).
func (m *MemoryStore) BoundTrafficIDs(context.Context) (map[string]bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]bool{}
	for _, e := range m.byEvID {
		if e.TrafficID != "" {
			out[e.TrafficID] = true
		}
	}
	return out, nil
}

func (m *MemoryStore) SetEvidenceStatus(ctx context.Context, id string, status VerifyStatus, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.byEvID[id]
	if !ok {
		return ErrNotFound
	}
	e.VerifyStatus = status
	if note != "" {
		e.Note = note
	}
	return nil
}

// remediationMerge decides whether an incoming (text, source) pair replaces
// the stored one on dedup. Authored fixes (tool/ai) outrank resolver
// fallbacks (catalog/generic); an empty incoming text never wins.
func remediationMerge(inText, inSource, oldText, oldSource string) bool {
	if strings.TrimSpace(inText) == "" {
		return false
	}
	if strings.TrimSpace(oldText) == "" {
		return true
	}
	inAuthored := inSource == remediation.SourceTool || inSource == remediation.SourceAI
	oldAuthored := oldSource == remediation.SourceTool || oldSource == remediation.SourceAI
	if oldAuthored && !inAuthored {
		return false
	}
	return true
}

func sevRank(s Severity) int {
	switch s {
	case SevCritical:
		return 0
	case SevHigh:
		return 1
	case SevMedium:
		return 2
	case SevLow:
		return 3
	default:
		return 4
	}
}
