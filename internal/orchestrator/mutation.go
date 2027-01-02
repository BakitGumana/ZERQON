package orchestrator

// Mutation leases per host (write-enabled safety, Phase 1.1): with writes
// allowed several workers can run state-changing calls against one host at
// once. A mutating intent (declared by the planner) acquires a lease for its
// host on claim; the queue's claim gate refuses a second mutating intent for
// a leased host until the lease is released (completion, release) or expires
// on the same clock as the intent lease (e.g. Progress renewals).

import (
	"context"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// normalizeHost reduces a URL, host:port or bare hostname to the lowercase
// hostname the lease keys on.
func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	h := u.Hostname()
	if h == "" {
		h = u.Host
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
}

// hostOfTarget derives the fallback lease host from the task target.
func hostOfTarget(target string) string { return normalizeHost(target) }

// mutationHost is the host an intent's lease keys on: the planner's explicit
// host when set, else the task target's host.
func (e *Engine) mutationHost(in *core.Intent) string {
	if in == nil {
		return ""
	}
	if h := normalizeHost(in.Host); h != "" {
		return h
	}
	e.mu.Lock()
	var target string
	if e.task != nil {
		target = e.task.Target
	}
	e.mu.Unlock()
	if target == "" && e.deps.Graph != nil && in.TaskID != "" {
		if t, err := e.deps.Graph.Task(context.Background(), in.TaskID); err == nil && t != nil {
			target = t.Target
		}
	}
	return hostOfTarget(target)
}

// mutationLeaseGiveUp is how long a worker retries a failing lease store
// before it hands the intent back.
const mutationLeaseGiveUp = time.Minute

// acquireMutationLease claims the host lease for a just-claimed mutating
// intent. False means the pass must not run: another live lease holds the
// host, or the lease could not be recorded. The caller then returns the
// intent to the queue.
//
// A store error never lets the pass through: without a recorded lease the
// next worker would see the host as free. The worker keeps its claim and
// retries instead, because an acquire whose reply was lost may have been
// recorded, and only this owner can take that lease again.
func (e *Engine) acquireMutationLease(ctx context.Context, in *core.Intent, owner string) bool {
	if in == nil || !in.Mutation {
		return true
	}
	host := e.mutationHost(in)
	if host == "" {
		return true // no host to serialize on
	}
	lease := e.cfg.Lease
	if lease <= 0 {
		lease = 2 * time.Minute // the queue's default claim
	}
	start := time.Now()
	for failures := 0; ; failures++ {
		now := time.Now().UTC()
		ok, err := e.deps.Graph.AcquireMutationLease(ctx, &core.MutationLease{
			TaskID: in.TaskID, Host: host, IntentID: in.ID, Owner: owner,
			Acquired: now, Expires: now.Add(lease),
		})
		if err == nil {
			if ok && failures > 0 {
				log.Printf("orchestrator: mutation lease store recovered task=%s host=%s intent=%s after %s",
					in.TaskID, host, in.ID, time.Since(start).Round(time.Millisecond))
				if e.campaignHeld() {
					e.releaseMutationLease(ctx, in, owner)
					return false
				}
			}
			return ok
		}
		if failures == 0 {
			log.Printf("orchestrator: acquire mutation lease task=%s host=%s intent=%s, retrying: %v",
				in.TaskID, host, in.ID, err)
			(&campaignWarnings{graph: e.deps.Graph, taskID: in.TaskID}).warn(
				"the mutation lease for " + host + " could not be recorded; state-changing work on this host waits until it can")
		}
		waited := time.Since(start)
		if ctx.Err() != nil || e.campaignHeld() || waited >= min(mutationLeaseGiveUp, lease/4) {
			// Past half the claim the pass could outlive it, so stop either way.
			if e.handBackMutation(ctx, in, host, owner) || ctx.Err() != nil || waited >= lease/2 {
				return false
			}
		}
		timer := time.NewTimer(250 * time.Millisecond << min(failures, 4)) // at most 4s
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
}

// handBackMutation returns an intent that never got its lease to the queue.
// The lease goes first: one left behind under this owner would lock the next
// worker out of the intent. False means the worker still holds the claim.
func (e *Engine) handBackMutation(ctx context.Context, in *core.Intent, host, owner string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.deps.Graph.ReleaseMutationLease(ctx, in.TaskID, host, in.ID, owner); err != nil {
		return false
	}
	return e.deps.Queue.Release(ctx, in.ID, owner) == nil
}

// renewMutationLease extends a live mutation lease on the same clock as the
// intent lease (called after a successful Progress renewal).
func (e *Engine) renewMutationLease(ctx context.Context, in *core.Intent, owner string) {
	if in == nil || !in.Mutation {
		return
	}
	host := e.mutationHost(in)
	if host == "" {
		return
	}
	now := time.Now().UTC()
	if _, err := e.deps.Graph.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: in.TaskID, Host: host, IntentID: in.ID, Owner: owner,
		Acquired: now, Expires: now.Add(e.cfg.Lease),
	}); err != nil {
		log.Printf("orchestrator: renew mutation lease task=%s host=%s intent=%s: %v",
			in.TaskID, host, in.ID, err)
	}
}

// releaseMutationLease frees the host lease this owner holds for the intent.
// Owner-scoped: a stale worker whose lease was reclaimed cannot drop the new
// owner's lease.
func (e *Engine) releaseMutationLease(ctx context.Context, in *core.Intent, owner string) {
	if in == nil || !in.Mutation {
		return
	}
	host := e.mutationHost(in)
	if host == "" {
		return
	}
	if err := e.deps.Graph.ReleaseMutationLease(ctx, in.TaskID, host, in.ID, owner); err != nil {
		log.Printf("orchestrator: release mutation lease task=%s host=%s intent=%s: %v",
			in.TaskID, host, in.ID, err)
	}
}
