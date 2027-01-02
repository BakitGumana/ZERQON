package web

// One controller per task, across processes. The in-process v2Runs map stops
// a second start/delete in THIS process, but two consoles on one Postgres
// database (or a later runner split) are invisible to each other's map. A
// second controller is worse than a stray delete: strict startup interrupts
// running attempts, releases the task's mutation leases and requeues active
// intents (strict.go), and every process owns workers named "worker-1..N", so
// owner-scoped completes and releases do not fence one process from another.
//
// The fence is a per-task Postgres SESSION advisory lock held on one pinned
// connection for the whole run (the same primitive the migrator uses). It
// needs no schema and no heartbeat, and Postgres drops it the moment the
// holding connection closes - a crashed controller frees it promptly, so a
// genuinely dead "running" task is always deletable and restartable. On the
// memory/dev store there is no shared backend to fence across, so the lock is
// an in-process set that mirrors the API (and lets tests hold it as "another
// process").
//
// Known limits, acceptable for now and better than today's nothing:
//   - PgBouncer in transaction-pooling mode breaks session advisory locks;
//     a deployment behind one needs the heartbeat-row design instead.
//   - If the pinned connection drops mid-run the fence is lost until the run
//     ends; a second start could then slip in. Each run pins one connection,
//     so a busy console may need a larger pool than campaigns + spares.

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// runLockNamespace keeps this lock's key space distinct from any other
// advisory lock (the two-int form is a different space from the single-int
// one the knowledge store and migrator use, so they can never collide).
// 0x5A52 = "ZR".
const runLockNamespace = 0x5A52

// tryLockRun takes the task's run lock without blocking. ok=false means
// another live controller holds it (refuse: 409). release frees it and must
// be called exactly once when the run (or the delete) ends.
func (s *Server) tryLockRun(ctx context.Context, taskID string) (release func(), ok bool, err error) {
	if db := s.runLockDB(); db != nil {
		return pgTryLockRun(ctx, db, taskID)
	}
	// Memory/dev: fence within the process only (all there is without a
	// shared backend). The v2Runs map already does this for live runs; the
	// set mirrors the lock API so callers and tests are uniform.
	s.runLockMu.Lock()
	defer s.runLockMu.Unlock()
	if s.runLocks == nil {
		s.runLocks = map[string]bool{}
	}
	if s.runLocks[taskID] {
		return nil, false, nil
	}
	s.runLocks[taskID] = true
	return func() {
		s.runLockMu.Lock()
		delete(s.runLocks, taskID)
		s.runLockMu.Unlock()
	}, true, nil
}

// anyRunLockHeld reports whether any task's run lock is held, in this process
// or another. It backs the "is a campaign running anywhere?" guard on the
// destructive delete-all-traffic path, which the in-process job map alone
// cannot answer across processes. On Postgres it reads pg_locks for this
// namespace's two-int advisory locks (objsubid=1 is the two-int form; the
// single-int form the knowledge store uses is objsubid=2, so it never shows
// here). On the memory store there is no shared backend, so the caller's
// in-process check is the whole truth and this returns false.
//
// In pg_locks a two-int advisory lock records classid = its first key (our
// namespace) and objsubid = 2; the single-int form the knowledge store and
// migrator use records objsubid = 1, so the namespace filter alone already
// excludes them, and objsubid = 2 is a belt-and-braces guard.
func (s *Server) anyRunLockHeld(ctx context.Context) (bool, error) {
	db := s.runLockDB()
	if db == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND granted`,
		runLockNamespace,
	).Scan(&n); err != nil {
		return false, fmt.Errorf("run lock census: %w", err)
	}
	return n > 0, nil
}

// runLockDB is the engine's Postgres handle, or nil on the memory store.
func (s *Server) runLockDB() *sql.DB {
	if s.V2 == nil || s.V2.Graph == nil {
		return nil
	}
	return s.V2.Graph.PostgresDB()
}

// pgTryLockRun acquires the session advisory lock on its own pinned
// connection. The lock lives until release closes that connection.
func pgTryLockRun(ctx context.Context, db *sql.DB, taskID string) (func(), bool, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("run lock: connection: %w", err)
	}
	var got bool
	if err := conn.QueryRowContext(ctx,
		`SELECT pg_try_advisory_lock($1, hashtext($2))`, runLockNamespace, taskID,
	).Scan(&got); err != nil {
		_ = conn.Close()
		return nil, false, fmt.Errorf("run lock: acquire: %w", err)
	}
	if !got {
		_ = conn.Close() // closing also drops nothing we hold; just return the conn
		return nil, false, nil
	}
	return func() {
		// Best-effort explicit unlock; closing the connection frees it
		// regardless (and is what protects against a crash).
		_, _ = conn.ExecContext(context.WithoutCancel(ctx),
			`SELECT pg_advisory_unlock($1, hashtext($2))`, runLockNamespace, taskID)
		_ = conn.Close()
	}, true, nil
}
