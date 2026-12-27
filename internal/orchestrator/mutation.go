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

	"github.com/IloveSinigang666/zerqon/internal/core"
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

// acquireMutationLease claims the host lease for a just-claimed mutating
// intent. Store errors fail open (matching the todolist claim gate's
// transient-failure posture); a live lease held elsewhere returns false and
// the caller returns the intent to the queue.
func (e *Engine) acquireMutationLease(ctx context.Context, in *core.Intent, owner string) bool {
	if in == nil || !in.Mutation {
		return true
	}
	host := e.mutationHost(in)
	if host == "" {
		return true // no host to serialize on
	}
	now := time.Now().UTC()
	ok, err := e.deps.Graph.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: in.TaskID, Host: host, IntentID: in.ID, Owner: owner,
		Acquired: now, Expires: now.Add(e.cfg.Lease),
	})
	if err != nil {
		log.Printf("orchestrator: acquire mutation lease task=%s host=%s intent=%s: %v",
			in.TaskID, host, in.ID, err)
		return true
	}
	return ok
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
