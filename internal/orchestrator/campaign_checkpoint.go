package orchestrator

// campaign_checkpoint.go: the campaign checkpoint manifest (Phase 4).
//
// The manifest is written at SAFE COMMITTED BOUNDARIES - after a planner
// decision commits, after an attempt's completion commits, and on the
// terminal transition - and never before the queue/knowledge writes it
// summarizes. On resume it is VALIDATED against the canonical record:
// the canonical knowledge graph, queue, evidence and findings always win
// on divergence; the checkpoint supplies task-accounting context, detects
// partial writes, and gives the operator a loud, honest resume summary.
//
// It is explicitly NOT a second source of truth: an invalid, corrupt or
// stale checkpoint can never corrupt canonical state, and memory-only
// runs honestly get no durable checkpoint at all (nothing survives the
// process there).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// CheckpointSchemaVersion is bumped for incompatible manifest changes. A
// stored manifest with a different version is ignored on load - old
// manifests never block a resume.
const CheckpointSchemaVersion = 1

// CampaignCheckpoint is one campaign's resume manifest.
type CampaignCheckpoint struct {
	SchemaVersion int       `json:"schema_version"`
	TaskID        string    `json:"task_id"`
	CreatedAt     time.Time `json:"created_at"`
	// KnowledgeSeq is the canonical graph's seq at write time.
	KnowledgeSeq int64 `json:"knowledge_seq"`
	// Queue counts at write time (post-commit).
	QueuePending int `json:"queue_pending"`
	QueueClaimed int `json:"queue_claimed"`
	// OpenLeaseIDs are the claimed intents' ids at write time - the work
	// that was in flight when the manifest was taken.
	OpenLeaseIDs []string `json:"open_lease_ids,omitempty"`
	// Task accounting snapshot (the graph task row is canonical; this is
	// the tamper/consistency copy).
	TaskStatus    string `json:"task_status"`
	BudgetTokens  int64  `json:"budget_tokens"`
	TokensUsed    int64  `json:"tokens_used"`
	TurnsUsed     int    `json:"turns_used"`
	WrapUpReserve int64  `json:"wrap_up_reserve"`
	// WorkerCeiling is the worker width the planner chose; 0 = full pool.
	WorkerCeiling int `json:"worker_ceiling,omitempty"`
	// Record inventories for the resume summary.
	GoalIDs    []string `json:"goal_ids,omitempty"`
	AttemptIDs []string `json:"attempt_ids,omitempty"`
	// ContentHash covers every deterministic field above (SHA-256).
	ContentHash string `json:"content_hash"`
}

// CheckpointStore persists campaign checkpoints. Nil in Deps = no durable
// checkpointing (memory-only runs); the engine writes nothing and resume
// proceeds from the canonical record alone.
type CheckpointStore interface {
	// SaveCampaignCheckpoint persists one manifest; implementations assign
	// and return the per-campaign write counter (seq).
	SaveCampaignCheckpoint(ctx context.Context, cp *CampaignCheckpoint) (int64, error)
	// LatestCampaignCheckpoint returns the newest stored manifest for the
	// task, or nil when none exists.
	LatestCampaignCheckpoint(ctx context.Context, taskID string) (*CampaignCheckpoint, error)
}

// hashCheckpoint computes the manifest's content hash over every
// deterministic field. The hash is a tamper/self-consistency check of the
// WRITTEN manifest - not a comparison against live state (that is the
// resume validation's job, where canonical records always win).
func hashCheckpoint(cp *CampaignCheckpoint) string {
	h := sha256.New()
	writeField := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0})
		}
	}
	ids := func(xs []string) string {
		cp := append([]string(nil), xs...)
		sort.Strings(cp)
		return strings.Join(cp, ",")
	}
	writeField(
		fmt.Sprint(cp.SchemaVersion), cp.TaskID,
		fmt.Sprint(cp.KnowledgeSeq),
		fmt.Sprint(cp.QueuePending), fmt.Sprint(cp.QueueClaimed),
		ids(cp.OpenLeaseIDs),
		cp.TaskStatus,
		fmt.Sprint(cp.BudgetTokens), fmt.Sprint(cp.TokensUsed),
		fmt.Sprint(cp.TurnsUsed), fmt.Sprint(cp.WrapUpReserve),
		ids(cp.GoalIDs), ids(cp.AttemptIDs),
	)
	// Hashed only when set, so manifests written before the field existed
	// still verify.
	if cp.WorkerCeiling != 0 {
		writeField("worker_ceiling", fmt.Sprint(cp.WorkerCeiling))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Seal stamps the schema version and content hash onto the manifest.
func (cp *CampaignCheckpoint) Seal() {
	cp.SchemaVersion = CheckpointSchemaVersion
	cp.ContentHash = hashCheckpoint(cp)
}

// Verify reports whether the manifest is self-consistent: known schema
// version and an intact content hash. A manifest that fails either is
// ignored on resume - it can never corrupt canonical state.
func (cp *CampaignCheckpoint) Verify() error {
	if cp == nil {
		return fmt.Errorf("nil checkpoint")
	}
	if cp.SchemaVersion != CheckpointSchemaVersion {
		return fmt.Errorf("checkpoint schema %d != %d (ignored)", cp.SchemaVersion, CheckpointSchemaVersion)
	}
	if want := hashCheckpoint(cp); want != cp.ContentHash {
		return fmt.Errorf("checkpoint content hash mismatch (manifest tampered or truncated)")
	}
	return nil
}

// ---- memory implementation (tests + in-process resume) --------------------

// MemoryCheckpointStore keeps manifests in memory. Honest about what it
// is: it survives ENGINE restarts within one process (the unit-test shape
// for resume), not process restarts.
type MemoryCheckpointStore struct {
	mu   sync.Mutex
	seq  map[string]int64
	byID map[string][]*CampaignCheckpoint // task -> ascending
}

// NewMemoryCheckpointStore returns an empty in-memory checkpoint store.
func NewMemoryCheckpointStore() *MemoryCheckpointStore {
	return &MemoryCheckpointStore{seq: map[string]int64{}, byID: map[string][]*CampaignCheckpoint{}}
}

func (m *MemoryCheckpointStore) SaveCampaignCheckpoint(_ context.Context, cp *CampaignCheckpoint) (int64, error) {
	if cp == nil || strings.TrimSpace(cp.TaskID) == "" {
		return 0, fmt.Errorf("checkpoint needs a task id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq[cp.TaskID]++
	n := m.seq[cp.TaskID]
	cp.CreatedAt = time.Now().UTC()
	clone := *cp
	m.byID[cp.TaskID] = append(m.byID[cp.TaskID], &clone)
	return n, nil
}

func (m *MemoryCheckpointStore) LatestCampaignCheckpoint(_ context.Context, taskID string) (*CampaignCheckpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.byID[taskID]
	if len(list) == 0 {
		return nil, nil
	}
	clone := *list[len(list)-1]
	return &clone, nil
}

// PostgresCheckpointStore (checkpoint_pg.go) completes the interface for
// durable runs.
var _ CheckpointStore = (*MemoryCheckpointStore)(nil)

// marshalCheckpoint renders a manifest for storage (the Postgres store
// keeps the manifest as JSONB).
func marshalCheckpoint(cp *CampaignCheckpoint) ([]byte, error) {
	return json.Marshal(cp)
}

func unmarshalCheckpoint(raw []byte) (*CampaignCheckpoint, error) {
	var cp CampaignCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, fmt.Errorf("checkpoint decode: %w", err)
	}
	return &cp, nil
}

// ---- engine-side write + resume validation --------------------------------

// checkpointCampaign builds and persists one manifest at a SAFE BOUNDARY:
// the queue/knowledge writes it summarizes are already committed. Cheap
// dedupe: when nothing moved since the previous write (same knowledge seq,
// queue counts and spend), the write is skipped - boundary events stay
// bounded by real progress. Failures are logged, never fatal: the
// canonical record is the truth, the manifest only reports.
func (e *Engine) checkpointCampaign(ctx context.Context, reason string) {
	if e == nil || e.deps.Checkpoints == nil || e.deps.Knowledge == nil {
		return
	}
	task := e.snapshotTask()
	if task == nil {
		return
	}
	snap, err := e.deps.Knowledge.Snapshot(ctx, task.ID)
	if err != nil {
		// No canonical read, no manifest - never guess.
		return
	}
	// The engine's LIVE status (finish sets e.status, not the task struct
	// copy): the terminal manifest must record the closing state.
	e.mu.Lock()
	liveStatus := string(e.status)
	ceiling := e.workerCeiling
	e.mu.Unlock()
	pending, claimed, _ := e.deps.Queue.Counts(ctx, task.ID)
	var open []string
	if intents, ierr := e.deps.Queue.Pending(ctx, task.ID); ierr == nil {
		for _, in := range intents {
			if in.State == core.IntentClaimed {
				open = append(open, in.ID)
			}
		}
	}
	goalIDs := make([]string, 0, len(snap.Goals))
	for _, g := range snap.Goals {
		goalIDs = append(goalIDs, g.ID)
	}
	attemptIDs := make([]string, 0, len(snap.Attempts))
	for _, a := range snap.Attempts {
		attemptIDs = append(attemptIDs, a.ID)
	}
	cp := &CampaignCheckpoint{
		TaskID: task.ID, CreatedAt: time.Now().UTC(),
		KnowledgeSeq: snap.Seq, QueuePending: pending, QueueClaimed: claimed,
		OpenLeaseIDs: open, TaskStatus: liveStatus,
		BudgetTokens: task.BudgetTokens, TokensUsed: task.TokensUsed,
		TurnsUsed: task.TurnsUsed, WrapUpReserve: task.WrapUpReserve,
		GoalIDs: goalIDs, AttemptIDs: attemptIDs,
		WorkerCeiling: ceiling,
	}
	cp.Seal()
	// Boundary dedupe: an unchanged fingerprint means nothing committed
	// since the previous manifest - no row. Spend is deliberately EXCLUDED:
	// turns tick every planner turn, and per-turn rows are noise; the
	// fingerprint tracks committed campaign state (and the live task
	// status, so the terminal manifest is always written). Only a large
	// spend counts as change, so a crash cannot hide one from the resume.
	e.mu.Lock()
	fingerprint := fmt.Sprintf("%d/%d/%d/%d/%s/%d/%d", snap.Seq, pending, claimed, len(attemptIDs), liveStatus, task.TokensUsed/checkpointSpendStep, ceiling)
	same := fingerprint == e.lastCheckpointFingerprint
	e.lastCheckpointFingerprint = fingerprint
	e.mu.Unlock()
	if same {
		return
	}
	if _, err := e.deps.Checkpoints.SaveCampaignCheckpoint(ctx, cp); err != nil {
		log.Printf("orchestrator: checkpoint save (%s): %v", reason, err)
		return
	}
	e.planTrace(ctx, "plan", map[string]any{
		"action": "checkpoint", "reason": reason,
		"knowledge_seq": cp.KnowledgeSeq, "pending": cp.QueuePending, "claimed": cp.QueueClaimed,
	})
}

// validateResumeCheckpoint loads and validates the newest manifest at
// strict startup and reports an operator-visible resume summary. Canonical
// records ALWAYS win: a manifest that is ahead of the canonical record
// means a partial write and is REPORTED, never applied; an invalid or
// stale manifest is ignored with a trace. Resume itself proceeds from the
// canonical record regardless of what the manifest says.
func (e *Engine) validateResumeCheckpoint(ctx context.Context, task *core.Task, snap *knowledge.Snapshot) {
	if e == nil || e.deps.Checkpoints == nil || task == nil {
		return
	}
	cp, err := e.deps.Checkpoints.LatestCampaignCheckpoint(ctx, task.ID)
	if err != nil {
		log.Printf("orchestrator: resume: checkpoint load failed (%v); continuing from the canonical record", err)
		e.planTrace(ctx, "plan", map[string]any{"action": "resume_checkpoint", "status": "load_failed"})
		return
	}
	if cp == nil {
		// No manifest: a fresh campaign or a memory run - nothing to
		// validate, nothing to report.
		return
	}
	payload := map[string]any{
		"action": "resume_checkpoint", "knowledge_seq": cp.KnowledgeSeq,
		"checkpoint_age_sec": time.Since(cp.CreatedAt).Round(time.Second).Seconds(),
	}
	if verr := cp.Verify(); verr != nil {
		// Invalid manifest: ignored, loud. Canonical state is untouched.
		log.Printf("orchestrator: resume: checkpoint IGNORED (%v); the canonical record wins", verr)
		payload["status"] = "invalid"
		e.planTrace(ctx, "plan", payload)
		return
	}
	payload["status"] = "valid"
	if e.cfg.ContinueGoal != "" {
		// A continue is a new objective on a fresh budget: the prior spend
		// is history, not a cap on the new work.
		payload["fresh_budget"] = true
	} else {
		e.restoreSpend(cp, payload)
		// The planner's worker width is a choice no canonical record holds. A
		// continue starts wide: the width was chosen for the old objective.
		if cp.WorkerCeiling > 0 {
			e.setWorkerCeiling(cp.WorkerCeiling)
			payload["worker_ceiling"] = cp.WorkerCeiling
		}
	}
	if snap != nil && cp.KnowledgeSeq > snap.Seq {
		// The manifest is AHEAD of the canonical record: a partial write
		// was detected (the queue/checkpoint commit landed, the knowledge
		// commit did not). Canonical wins; the divergence is reported.
		log.Printf("orchestrator: resume: checkpoint seq %d is AHEAD of the canonical record (seq %d) - partial write detected; the canonical record wins",
			cp.KnowledgeSeq, snap.Seq)
		payload["status"] = "partial_write_detected"
		payload["canonical_seq"] = snap.Seq
	}
	// Operator-visible resume summary: what the campaign comes back with.
	if snap != nil {
		log.Printf("orchestrator: resume: campaign %s continues from knowledge seq %d (goals=%d attempts=%d findings=%d evidence=%d; checkpoint: tokens_used=%d turns_used=%d status=%s)",
			shortID(task.ID), snap.Seq, len(snap.Goals), len(snap.Attempts), len(snap.Findings),
			len(snap.Evidence), cp.TokensUsed, cp.TurnsUsed, orDash(cp.TaskStatus))
		payload["canonical_seq"] = snap.Seq
		payload["goals"] = len(snap.Goals)
	}
	e.planTrace(ctx, "plan", payload)
}

// checkpointSpendStep is the spend that is worth a manifest of its own.
const checkpointSpendStep = 250_000

// restoreSpend continues the campaign's budget where the manifest left it. A
// budget the operator names for this run replaces the recorded one; either way
// it caps the whole campaign, earlier runs included. When that leaves only the
// wrap-up window, resuming is the decision to spend more, so the run gets one
// more allowance instead of closing at once.
func (e *Engine) restoreSpend(cp *CampaignCheckpoint, payload map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task
	if t == nil || cp.TokensUsed <= 0 && cp.TurnsUsed <= 0 {
		return
	}
	t.TokensUsed += cp.TokensUsed
	t.TurnsUsed += cp.TurnsUsed
	if e.cfg.TaskBudgetDefaulted && cp.BudgetTokens > 0 {
		t.BudgetTokens = cp.BudgetTokens
	}
	if t.BudgetTokens > 0 && t.TokensUsed+wrapUpWindow(t) >= t.BudgetTokens {
		t.BudgetTokens = t.TokensUsed + min(t.BudgetTokens, e.cfg.TaskBudget)
		payload["budget_extended"] = true
	}
	if t.BudgetTurns > 0 && t.TurnsUsed+t.BudgetTurns/10 >= t.BudgetTurns {
		t.BudgetTurns = t.TurnsUsed + e.cfg.TaskTurns
	}
	payload["tokens_used"], payload["budget_tokens"] = t.TokensUsed, t.BudgetTokens
}

// snapshotTask returns a copy of the engine's task under lock.
func (e *Engine) snapshotTask() *core.Task {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil {
		return nil
	}
	cp := *e.task
	return &cp
}
