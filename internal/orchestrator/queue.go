package orchestrator

import (
	"context"
	"errors"
	"log"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
)

// ErrNoIntent is returned by a non-blocking claim when the queue is empty.
var ErrNoIntent = errors.New("orchestrator: no claimable intent")

// ErrNotPending is returned by Drop when the intent is claimed or terminal
// (a running pass needs kill_work; a terminal intent is already done).
var ErrNotPending = errors.New("orchestrator: intent is not pending")

// ErrLeaseLost is returned when a worker tries to finish or report progress
// on an intent whose lease it no longer holds (reaped after expiry and
// possibly re-claimed by another worker).
var ErrLeaseLost = errors.New("orchestrator: intent lease lost")

// ErrQueueClosed is returned once the queue is closed for good. Every other
// Claim error may be transient.
var ErrQueueClosed = errors.New("orchestrator: queue closed")

// retryClaim decides what a worker does about a failed Claim: false when it
// must exit (shutdown, closed queue), otherwise true after a backoff. A
// database blip must not shrink the worker pool for the rest of the run.
func retryClaim(ctx context.Context, owner string, err error, failures int) bool {
	if ctx.Err() != nil || errors.Is(err, ErrQueueClosed) {
		return false
	}
	delay := 250 * time.Millisecond
	if !errors.Is(err, ErrNoIntent) {
		if failures == 0 {
			log.Printf("orchestrator: %s claim failed, retrying: %v", owner, err)
		}
		delay <<= min(failures, 4) // at most 4s
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Queue is the intent queue contract: one producer (the planner) and N
// consumers (workers). A claim is a lease, not a pop: an expired lease is
// reclaimed, so a crashed worker cannot strand work. Complete, Release and
// Progress are owner-scoped: a stale worker whose lease was reclaimed can
// never finalize, release or renew another worker's intent.
type Queue interface {
	Add(ctx context.Context, intent *core.Intent) error
	Claim(ctx context.Context, taskID, owner string, lease time.Duration) (*core.Intent, error)
	Complete(ctx context.Context, intentID, owner string, state core.IntentState, summary string) error
	// Release returns a claimed intent to pending WITHOUT running it, and
	// only while it is still claimed (and still held by owner): a release
	// that lost a race against an operator action (a loop-pause Skip
	// completes the intent) must never resurrect the terminal state that
	// operator action wrote. Idempotent: releasing an intent that is not
	// claimed (or not present, or owned by someone else) is a no-op.
	Release(ctx context.Context, intentID, owner string) error
	// Progress persists an intent's spend mid-run so a reclaimed intent
	// (expired lease) resumes with the budget it already consumed, and renews
	// the owner's live lease so a slow pass is not reaped out from under it.
	Progress(ctx context.Context, intentID, owner string, tokens, turns int64, lease time.Duration) error
	RequeueExpired(ctx context.Context, now time.Time) (int, error)
	Pending(ctx context.Context, taskID string) ([]core.Intent, error)
	Counts(ctx context.Context, taskID string) (pending, claimed int, err error)
	Close()
}

// ClaimGateQueue is implemented by queues that can evaluate the todolist gate
// in Go. The PostgreSQL queue enforces the same rule in SQL (claimableSQL) and
// does not implement this.
type ClaimGateQueue interface {
	SetClaimGate(fn func(ctx context.Context, taskID string, in *core.Intent) bool)
}

// SignalingQueue can be nudged when a proof lands, so a worker parked in
// Claim re-evaluates the gate instead of sleeping until the next write.
type SignalingQueue interface {
	Signal()
}

// RecentQueue is implemented by queues that can look back at terminal work.
// The planner's journal renders the newest completed intents so the model
// can learn from what already failed instead of re-asking it. Optional: a
// queue without history renders no journal.
type RecentQueue interface {
	Recent(ctx context.Context, taskID string, n int) ([]core.Intent, error)
}

// DroppableQueue is implemented by queues that can retract a PENDING
// intent (Phase 4.6): the planner's drop_intent retires queued work it no
// longer wants — an extension it decides against, or an intent superseded
// by new findings. Claimed passes need kill_work instead; terminal intents
// are already done. Optional: queues without it refuse the drop.
type DroppableQueue interface {
	Drop(ctx context.Context, intentID string) error
}

// ReconcileQueue is implemented by queues that can close work left active by
// a crashed controller. The strict chassis calls it at startup: an attempt in
// flight when the process died cannot be committed, and queued work from the
// dead controller must never run behind the new planner's back. Both are
// marked failed with an explicit summary; the planner then decides fresh.
// The intents named in resume go back to pending instead.
type ReconcileQueue interface {
	ReconcileTask(ctx context.Context, taskID, summary string, resume ...string) (int, error)
}

// ReconcileTask implements ReconcileQueue.
func (q *memQueue) ReconcileTask(ctx context.Context, taskID, summary string, resume ...string) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	now := time.Now().UTC()
	for _, in := range q.byTask[taskID] {
		if in.State != core.IntentPending && in.State != core.IntentClaimed {
			continue
		}
		in.LeaseOwner = ""
		in.LeaseUntil = time.Time{}
		delete(q.claimAt, in.ID)
		if slices.Contains(resume, in.ID) {
			in.State = core.IntentPending
			continue
		}
		in.State = core.IntentFailed
		in.ResultSummary = summary
		in.FinishedAt = now
		n++
	}
	q.signal()
	return n, nil
}

type memQueue struct {
	mu      sync.Mutex
	byTask  map[string][]*core.Intent
	byID    map[string]*core.Intent
	notify  chan struct{}
	closed  bool
	claimAt map[string]time.Time
	// gate is the todolist check the engine installs: an intent whose goal
	// or requirements are unsatisfied is not claimable. Nil means "always
	// claimable", so the queue stays usable without a graph.
	gate func(ctx context.Context, taskID string, in *core.Intent) bool
}

// NewMemoryQueue returns a concurrency-safe in-memory intent queue.
func NewMemoryQueue() Queue {
	return &memQueue{
		byTask:  map[string][]*core.Intent{},
		byID:    map[string]*core.Intent{},
		notify:  make(chan struct{}),
		claimAt: map[string]time.Time{},
	}
}

// signal broadcasts to every parked worker: close-and-replace wakes all
// waiters at once, whereas a cap-1 token channel woke only one worker and
// serialized a dispatched batch (observed: the second attempt began only
// after the first finished). Callers must hold q.mu.
func (q *memQueue) signal() {
	close(q.notify)
	q.notify = make(chan struct{})
}

// Signal wakes every worker parked in Claim so the todolist gate is
// re-evaluated (a goal was proved, unblocking its dependents).
func (q *memQueue) Signal() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.signal()
}

// SetClaimGate installs the todolist gate used by the in-memory queue. The
// PostgreSQL queue enforces the same rule in SQL at claim time; this twin
// keeps offline runs and the engine tests honest.
func (q *memQueue) SetClaimGate(fn func(ctx context.Context, taskID string, in *core.Intent) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.gate = fn
	q.signal()
}

// claimable reports whether the gate lets this intent run. Must be called
// with q.mu held (the gate may read the graph; it must not call back into
// the queue).
func (q *memQueue) claimable(ctx context.Context, taskID string, in *core.Intent) bool {
	if q.gate == nil {
		return true
	}
	return q.gate(ctx, taskID, in)
}

func (q *memQueue) Add(ctx context.Context, intent *core.Intent) error {
	if intent == nil {
		return errors.New("orchestrator: nil intent")
	}
	if intent.State == "" {
		intent.State = core.IntentPending
	}
	if intent.ID == "" {
		intent.ID = newIntentID()
	}
	if intent.CreatedAt.IsZero() {
		intent.CreatedAt = time.Now().UTC()
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return ErrQueueClosed
	}
	if _, exists := q.byID[intent.ID]; exists {
		q.mu.Unlock()
		return errors.New("orchestrator: duplicate intent id")
	}
	cp := *intent
	q.byTask[intent.TaskID] = append(q.byTask[intent.TaskID], &cp)
	q.byID[intent.ID] = &cp
	q.signal()
	q.mu.Unlock()
	return nil
}

func (q *memQueue) Claim(ctx context.Context, taskID, owner string, lease time.Duration) (*core.Intent, error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, ErrQueueClosed
		}
		now := time.Now().UTC()
		q.reapLocked(now)
		if in := q.takeLocked(ctx, taskID, owner, now.Add(lease)); in != nil {
			cp := *in
			q.mu.Unlock()
			return &cp, nil
		}
		wait := q.notify
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		case <-time.After(250 * time.Millisecond):
			// Lease expiry is timestamp-based (no writer fires when a
			// mutation lease lapses): re-check the gate periodically so a
			// parked worker does not sleep past the expiry.
		}
	}
}

// takeLocked picks the highest-priority, oldest pending intent for taskID
// that the todolist gate allows.
func (q *memQueue) takeLocked(ctx context.Context, taskID, owner string, until time.Time) *core.Intent {
	list := q.byTask[taskID]
	var best *core.Intent
	bestIdx := -1
	for i, in := range list {
		if in.State != core.IntentPending {
			continue
		}
		if !q.claimable(ctx, taskID, in) {
			continue
		}
		if best == nil || in.Priority > best.Priority ||
			(in.Priority == best.Priority && in.CreatedAt.Before(best.CreatedAt)) {
			best, bestIdx = in, i
		}
	}
	if best == nil {
		return nil
	}
	best.State = core.IntentClaimed
	best.LeaseOwner = owner
	best.LeaseUntil = until
	best.StartedAt = time.Now().UTC()
	q.claimAt[best.ID] = best.StartedAt
	_ = bestIdx
	return best
}

func (q *memQueue) Complete(ctx context.Context, intentID, owner string, state core.IntentState, summary string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	in, ok := q.byID[intentID]
	if !ok {
		return ErrNoIntent
	}
	if in.State != core.IntentClaimed || in.LeaseOwner != owner {
		return ErrLeaseLost
	}
	if state == "" {
		state = core.IntentDone
	}
	in.State = state
	in.ResultSummary = summary
	in.LeaseOwner = ""
	in.LeaseUntil = time.Time{}
	in.FinishedAt = time.Now().UTC()
	if state == core.IntentPending {
		// Handed back, not finished: it must not read as a past result.
		in.ResultSummary, in.FinishedAt = "", time.Time{}
	}
	delete(q.claimAt, intentID)
	q.signal()
	return nil
}

func (q *memQueue) Release(ctx context.Context, intentID, owner string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	in, ok := q.byID[intentID]
	if !ok || in.State != core.IntentClaimed || in.LeaseOwner != owner {
		return nil
	}
	in.State = core.IntentPending
	in.LeaseOwner = ""
	in.LeaseUntil = time.Time{}
	delete(q.claimAt, intentID)
	q.signal()
	return nil
}

// Drop retracts a PENDING intent (Phase 4.6, planner drop_intent): the
// work is removed from the queue entirely. Claimed passes are refused —
// kill_work retires those; terminal intents are already done.
func (q *memQueue) Drop(ctx context.Context, intentID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	in, ok := q.byID[intentID]
	if !ok || in.State != core.IntentPending {
		return ErrNotPending
	}
	delete(q.byID, intentID)
	delete(q.claimAt, intentID)
	byTask := q.byTask[in.TaskID]
	for i, queued := range byTask {
		if queued.ID == intentID {
			q.byTask[in.TaskID] = append(byTask[:i], byTask[i+1:]...)
			break
		}
	}
	q.signal()
	return nil
}

func (q *memQueue) Progress(ctx context.Context, intentID, owner string, tokens, turns int64, lease time.Duration) error {
	if tokens <= 0 && turns <= 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	in, ok := q.byID[intentID]
	if !ok {
		return ErrNoIntent
	}
	now := time.Now().UTC()
	if in.State != core.IntentClaimed || in.LeaseOwner != owner {
		return ErrLeaseLost
	}
	// An expired lease is already reclaimable; the worker that overshot it
	// must not resurrect its claim by reporting progress late.
	if !in.LeaseUntil.IsZero() && !now.Before(in.LeaseUntil) {
		return ErrLeaseLost
	}
	in.TokensUsed += tokens
	in.TurnsUsed += int(turns)
	if lease > 0 {
		in.LeaseUntil = now.Add(lease)
	}
	return nil
}

func (q *memQueue) RequeueExpired(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	n := q.reapLocked(now)
	if n > 0 {
		q.signal()
	}
	return n, nil
}

func (q *memQueue) reapLocked(now time.Time) int {
	n := 0
	for _, list := range q.byTask {
		for _, in := range list {
			if in.State == core.IntentClaimed && !in.LeaseUntil.IsZero() && now.After(in.LeaseUntil) {
				in.State = core.IntentPending
				in.LeaseOwner = ""
				in.LeaseUntil = time.Time{}
				delete(q.claimAt, in.ID)
				n++
			}
		}
	}
	return n
}

func (q *memQueue) Pending(ctx context.Context, taskID string) ([]core.Intent, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reapLocked(time.Now().UTC())
	out := make([]core.Intent, 0, len(q.byTask[taskID]))
	for _, in := range q.byTask[taskID] {
		cp := *in
		cp.Blocked = in.State == core.IntentPending && !q.claimable(ctx, taskID, in)
		out = append(out, cp)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank := stateRank(out[i].State) - stateRank(out[j].State); rank != 0 {
			return rank < 0
		}
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// stateRank orders the queue read model: work first, then history.
func stateRank(s core.IntentState) int {
	switch s {
	case core.IntentPending:
		return 0
	case core.IntentClaimed:
		return 1
	default:
		return 2
	}
}

// Recent returns up to n terminal intents (done/failed/dead) for a task,
// newest first. This is the planner's journal: what already ran, what it
// reported, and what failed - so the case file can warn against re-asking a
// dead end.
func (q *memQueue) Recent(ctx context.Context, taskID string, n int) ([]core.Intent, error) {
	if n <= 0 {
		return nil, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]core.Intent, 0, n)
	for _, in := range q.byTask[taskID] {
		switch in.State {
		case core.IntentDone, core.IntentFailed, core.IntentDead:
			out = append(out, *in)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].FinishedAt.After(out[j].FinishedAt)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out, nil
}

func (q *memQueue) Counts(ctx context.Context, taskID string) (pending, claimed int, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reapLocked(time.Now().UTC())
	for _, in := range q.byTask[taskID] {
		switch in.State {
		case core.IntentPending:
			// A blocked intent is waiting on the todolist, not on a worker:
			// counting it as pending would make Drain wait forever.
			if q.claimable(ctx, taskID, in) {
				pending++
			}
		case core.IntentClaimed:
			claimed++
		}
	}
	return pending, claimed, nil
}

func (q *memQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.signal()
}

func newIntentID() string { return graph.NewID() }
