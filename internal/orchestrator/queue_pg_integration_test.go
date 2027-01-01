//go:build postgres

package orchestrator

// Postgres integration test for the durable intent queue. Run against a
// disposable PostgreSQL database (Phase 0's docker-compose works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/orchestrator -run TestPostgresQueue

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func openQueuePG(t *testing.T) (*PostgresQueue, string) {
	t.Helper()
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("postgres ping: %v", err)
	}
	if err := migrate.Apply(context.Background(), db, dbschema.Migrations, "migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	// Intents reference a task; create a unique one per run.
	taskID := graph.NewID()
	gs := graph.NewPostgresStore(db)
	if err := gs.CreateTask(context.Background(), &core.Task{
		ID: taskID, Target: "https://integration.test", Goal: "queue test", Mode: "safe",
	}); err != nil {
		t.Fatal(err)
	}
	return NewPostgresQueue(db), taskID
}

func TestPostgresQueueRoundTrip(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	defer q.Close()

	low := &core.Intent{TaskID: taskID, Objective: "low priority", Priority: 1}
	high := &core.Intent{TaskID: taskID, Objective: "high priority", Priority: 9, AssetIDs: []string{graph.NewID()}}
	if err := q.Add(ctx, low); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(ctx, high); err != nil {
		t.Fatal(err)
	}

	// Priority order on claim.
	in, err := q.Claim(ctx, taskID, "worker-1", 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if in.ID != high.ID || in.State != core.IntentClaimed || in.LeaseOwner != "worker-1" {
		t.Fatalf("claim = %+v", in)
	}
	if len(in.AssetIDs) != 1 || in.AssetIDs[0] != high.AssetIDs[0] {
		t.Fatalf("asset_ids round trip = %v", in.AssetIDs)
	}

	// Progress persists spend on the claimed intent (lease 0 keeps the
	// original short lease intact for the expiry check below).
	if err := q.Progress(ctx, in.ID, "worker-1", 500, 3, 0); err != nil {
		t.Fatal(err)
	}

	// Expired lease is reclaimed with its spent budget intact.
	time.Sleep(40 * time.Millisecond)
	n, err := q.RequeueExpired(ctx, time.Now().UTC().Add(time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("requeued %d, want 1", n)
	}
	again, err := q.Claim(ctx, taskID, "worker-2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != high.ID || again.TokensUsed != 500 || again.TurnsUsed != 3 {
		t.Fatalf("reclaim lost progress: %+v", again)
	}
	if again.LeaseOwner != "worker-2" {
		t.Fatalf("lease owner = %q", again.LeaseOwner)
	}

	// Stale owner cannot complete after takeover.
	if err := q.Complete(ctx, again.ID, "worker-1", core.IntentFailed, "stale"); err != ErrLeaseLost {
		t.Fatalf("stale complete error = %v, want ErrLeaseLost", err)
	}

	// Complete.
	if err := q.Complete(ctx, again.ID, "worker-2", core.IntentDone, "ok"); err != nil {
		t.Fatal(err)
	}
	pending, claimed, err := q.Counts(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 1 || claimed != 0 { // `low` is still pending
		t.Fatalf("counts = %d pending, %d claimed", pending, claimed)
	}
	list, err := q.Pending(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].State != core.IntentPending {
		t.Fatalf("pending list = %+v", list)
	}
}

// TestPostgresMutationLeaseGateAndColumns checks the migration columns and
// the SQL half of the per-host mutation lease gate: a mutating intent is
// claimable only while no live lease for another intent holds its host, a
// read-only intent is never gated, and a stale owner cannot release the lease.
func TestPostgresMutationLeaseGateAndColumns(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	defer q.Close()
	gs := graph.New(graph.NewPostgresStore(q.db))

	first := &core.Intent{TaskID: taskID, Objective: "reset password", Priority: 9,
		Mutation: true, Host: "app.example"}
	if err := q.Add(ctx, first); err != nil {
		t.Fatal(err)
	}
	got, err := q.Claim(ctx, taskID, "worker-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Mutation || got.Host != "app.example" {
		t.Fatalf("mutation/host round trip = %v/%q, want true/app.example", got.Mutation, got.Host)
	}
	ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: taskID, Host: "app.example", IntentID: got.ID, Owner: "worker-1",
		Expires: time.Now().UTC().Add(time.Minute),
	})
	if err != nil || !ok {
		t.Fatalf("acquire lease = %v, %v", ok, err)
	}
	if leases, err := gs.MutationLeases(ctx, taskID); err != nil || len(leases) != 1 {
		t.Fatalf("leases = %+v, %v; want 1", leases, err)
	}

	second := &core.Intent{TaskID: taskID, Objective: "patch config", Priority: 8,
		Mutation: true, Host: "app.example"}
	readOnly := &core.Intent{TaskID: taskID, Objective: "read admin page", Priority: 1}
	for _, in := range []*core.Intent{second, readOnly} {
		if err := q.Add(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	list, err := q.Pending(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	blocked := map[string]bool{}
	for _, in := range list {
		blocked[in.Objective] = in.Blocked
	}
	if !blocked["patch config"] || blocked["read admin page"] {
		t.Fatalf("blocked flags = %v, want mutating blocked and read-only free", blocked)
	}
	if pending, claimed, err := q.Counts(ctx, taskID); err != nil || pending != 1 || claimed != 1 {
		t.Fatalf("counts = %d/%d, %v; want 1 pending / 1 claimed", pending, claimed, err)
	}

	next, err := q.Claim(ctx, taskID, "worker-2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != readOnly.ID {
		t.Fatalf("claimed %q, want the read-only intent while the lease is held", next.Objective)
	}
	// A stale owner cannot free the lease; the real owner can.
	if err := gs.ReleaseMutationLease(ctx, taskID, "app.example", got.ID, "stale-owner"); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := q.Claim(waitCtx, taskID, "worker-3", time.Minute); err == nil {
		t.Fatal("mutating intent claimed while the host lease is held")
	}
	if err := gs.ReleaseMutationLease(ctx, taskID, "app.example", got.ID, "worker-1"); err != nil {
		t.Fatal(err)
	}
	after, err := q.Claim(ctx, taskID, "worker-3", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != second.ID {
		t.Fatalf("claimed %q, want the second mutating intent after release", after.Objective)
	}
}

// TestPostgresQueueTodolistGate exercises the SQL half of the todolist gate:
// a dependent goal's intents and intents with `requires` are invisible to
// Claim and excluded from Counts until the prerequisite is proved, then the
// very same rows become claimable.
func TestPostgresQueueTodolistGate(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	defer q.Close()

	goalA, goalB := graph.NewID(), graph.NewID()
	if _, err := q.db.ExecContext(ctx, `
INSERT INTO engine.plan_goals (id, task_id, title, status) VALUES
	($1,$2,'recon','open'), ($3,$4,'exploit','open')`,
		goalA, taskID, goalB, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.db.ExecContext(ctx, `
UPDATE engine.plan_goals SET depends_on = ARRAY[$1]::uuid[] WHERE id = $2`,
		goalA, goalB); err != nil {
		t.Fatal(err)
	}

	first := &core.Intent{TaskID: taskID, GoalID: goalA, Objective: "recon", Priority: 2}
	dependent := &core.Intent{TaskID: taskID, GoalID: goalB, Objective: "exploit", Priority: 9}
	required := &core.Intent{TaskID: taskID, Objective: "report", Priority: 1, Requires: []string{goalB}}
	for _, in := range []*core.Intent{first, dependent, required} {
		if err := q.Add(ctx, in); err != nil {
			t.Fatal(err)
		}
	}

	pending, claimed, err := q.Counts(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 1 || claimed != 0 {
		t.Fatalf("counts with open dependencies = %d pending, %d claimed; want 1/0", pending, claimed)
	}
	list, err := q.Pending(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]bool{}
	for _, in := range list {
		state[in.Objective] = in.Blocked
	}
	if state["recon"] || !state["exploit"] || !state["report"] {
		t.Fatalf("blocked flags = %v", state)
	}

	// Only the prerequisite's intent is claimable, even though the dependent
	// intent has the highest priority.
	got, err := q.Claim(ctx, taskID, "worker-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != first.ID {
		t.Fatalf("claimed %q (%s), want the recon intent", got.Objective, got.ID)
	}

	// Nothing else is runnable; Claim must wait rather than hand out blocked
	// work.
	waitCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := q.Claim(waitCtx, taskID, "worker-2", time.Minute); err == nil {
		t.Fatal("blocked intents were claimed")
	}

	// Proving the prerequisite opens both dependents.
	if _, err := q.db.ExecContext(ctx, `UPDATE engine.plan_goals SET status='proved' WHERE id=$1`, goalA); err != nil {
		t.Fatal(err)
	}
	next, err := q.Claim(ctx, taskID, "worker-2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != dependent.ID {
		t.Fatalf("claimed %q, want the dependent intent", next.Objective)
	}
	// `report` requires goal B, which is still open.
	stillCtx, stillCancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stillCancel()
	if _, err := q.Claim(stillCtx, taskID, "worker-3", time.Minute); err == nil {
		t.Fatal("an intent whose requirement is unproved was claimed")
	}
}

// A pass handed back to pending carries no result; a real completion does.
func TestPostgresCompleteAsPendingLeavesNoResult(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	if err := q.Add(ctx, &core.Intent{TaskID: taskID, Objective: "handed back"}); err != nil {
		t.Fatal(err)
	}
	for _, state := range []core.IntentState{core.IntentPending, core.IntentDone} {
		in, err := q.Claim(ctx, taskID, "w", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.Complete(ctx, in.ID, "w", state, "summary"); err != nil {
			t.Fatal(err)
		}
		got, err := q.Pending(ctx, taskID)
		if err != nil || len(got) != 1 {
			t.Fatalf("intents=%+v err=%v", got, err)
		}
		finished := state == core.IntentDone
		if got[0].State != state || got[0].FinishedAt.IsZero() == finished || (got[0].ResultSummary != "") != finished {
			t.Fatalf("after %s: %+v", state, got[0])
		}
	}
}

// Every field the planner set survives the queue: the worker builds the
// attempt record from the claimed row.
func TestPostgresQueueKeepsThePlan(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	want := &core.Intent{TaskID: taskID, Objective: "o", Approach: "a", Surface: "/login", Question: "q",
		Technique: "t", PayloadFamily: "pf", AuthContext: "admin", Expected: "e", StopCondition: "s",
		EvidenceExpectation: "differential", ChangedBecause: "c", PremiseRefs: []string{"ev_1", "ev_2"},
		Hypothesis: "h", HypothesisKillsIf: "k", HypothesisRef: "hr", GateRef: "g", ExtendOf: "x"}
	if err := q.Add(ctx, want); err != nil {
		t.Fatal(err)
	}
	listed, err := q.Pending(ctx, taskID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("pending = %+v err=%v", listed, err)
	}
	claimed, err := q.Claim(ctx, taskID, "w", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]*core.Intent{"pending": &listed[0], "claimed": claimed} {
		if !reflect.DeepEqual(planOf(got), planOf(want)) {
			t.Errorf("%s plan = %+v, want %+v", name, planOf(got), planOf(want))
		}
	}
}

func TestPostgresRuntimeRecordsWhatPassesDid(t *testing.T) {
	q, _ := openQueuePG(t)
	checkRuntimeRecord(t, graph.New(graph.NewPostgresStore(q.db)))
}

func TestPostgresIntentTracesIgnoreOtherIntents(t *testing.T) {
	q, taskID := openQueuePG(t)
	a := &core.Intent{TaskID: taskID, Objective: "a"}
	b := &core.Intent{TaskID: taskID, Objective: "b"}
	for _, in := range []*core.Intent{a, b} {
		if err := q.Add(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	checkIntentTraces(t, graph.New(graph.NewPostgresStore(q.db)), taskID, a.ID, b.ID)
}

func TestPostgresInterruptedPassResumesAfterRestart(t *testing.T) {
	q, _ := openQueuePG(t)
	checkPassResumes(t, graph.New(graph.NewPostgresStore(q.db)), true)
}

// A finding stays credited to the intent that reported it first.
func TestPostgresFindingKeepsItsFirstIntent(t *testing.T) {
	q, taskID := openQueuePG(t)
	ctx := context.Background()
	store := evidence.NewPostgresStore(q.db)
	first := &core.Intent{TaskID: taskID, Objective: "a"}
	second := &core.Intent{TaskID: taskID, Objective: "b"}
	for _, in := range []*core.Intent{first, second} {
		if err := q.Add(ctx, in); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.AddFinding(ctx, &evidence.Finding{TaskID: taskID, IntentID: in.ID, Title: "Open admin",
			Severity: evidence.SevHigh, Module: "v2-worker", URL: "https://t.example", Fingerprint: "credit-" + taskID}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.ListFindings(ctx, taskID, 0)
	if err != nil || len(got) != 1 || got[0].IntentID != first.ID {
		t.Fatalf("findings = %+v err=%v, want one credited to %s", got, err, first.ID)
	}
}
