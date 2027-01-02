//go:build postgres

package graph

// Postgres integration test for the engine graph store. Run against a
// disposable PostgreSQL database (Phase 0's docker-compose works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/graph -run TestPostgresGraphRoundTrip

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func openGraphPG(t *testing.T) (*PostgresStore, string) {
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
	return NewPostgresStore(db), fmt.Sprintf("pg-graph-%d", time.Now().UnixNano())
}

func TestPostgresGraphRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, run := openGraphPG(t)
	svc := New(st)

	// The schema's company_id is a UUID FK; create a company to attach to.
	var companyID string
	if err := st.db.QueryRowContext(ctx,
		`INSERT INTO engine.companies (name) VALUES ($1) RETURNING id`,
		"pg-integration-"+fmt.Sprint(time.Now().UnixNano())).Scan(&companyID); err != nil {
		t.Fatal(err)
	}

	// tasks
	task := &core.Task{ID: NewID(), Target: "https://integration.test", Goal: "prove it", Mode: "safe", CompanyID: companyID, CreatedBy: "test"}
	if err := svc.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Task(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != task.Target || got.CompanyID != companyID {
		t.Fatalf("task round trip = %+v", got)
	}
	if err := svc.SetStatus(ctx, task.ID, core.TaskRunning, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateSpend(ctx, task.ID, 1234, 5, 8000); err != nil {
		t.Fatal(err)
	}
	if got, err = svc.Task(ctx, task.ID); err != nil || got.TokensUsed != 1234 || got.TurnsUsed != 5 || got.BudgetTokens != 8000 {
		t.Fatalf("spend round trip = %+v, %v", got, err)
	}

	// goals
	goal := &core.Goal{ID: NewID(), TaskID: task.ID, Title: "map the surface", Priority: 3}
	if err := svc.AddGoal(ctx, goal); err != nil {
		t.Fatal(err)
	}
	goals, _ := svc.Goals(ctx, task.ID)
	if len(goals) != 1 || goals[0].Status != core.GoalOpen {
		t.Fatalf("goals = %+v", goals)
	}
	if err := svc.ProveGoal(ctx, task.ID, goal.ID); err != nil {
		t.Fatal(err)
	}
	goals, _ = svc.Goals(ctx, task.ID)
	if goals[0].Status != core.GoalProved || goals[0].FinishedAt.IsZero() {
		t.Fatalf("proved goal = %+v", goals[0])
	}
	// A dependent goal keeps its prerequisite id across the store: this is
	// what the engine's SQL claim gate reads.
	dependent := &core.Goal{ID: NewID(), TaskID: task.ID, Title: "prove exposure",
		DependsOn: []string{goal.ID}, Priority: 2}
	if err := svc.AddGoal(ctx, dependent); err != nil {
		t.Fatal(err)
	}
	goals, _ = svc.Goals(ctx, task.ID)
	var storedDependent *core.Goal
	for i := range goals {
		if goals[i].ID == dependent.ID {
			storedDependent = &goals[i]
		}
	}
	if storedDependent == nil || len(storedDependent.DependsOn) != 1 || storedDependent.DependsOn[0] != goal.ID {
		t.Fatalf("dependent goal round trip = %+v", storedDependent)
	}

	// exploration nodes + edges. The engine mirrors every goal into the
	// exploration graph (addGoal); the raw store requires it for edges.
	if err := svc.AddNode(ctx, &core.ExplorationNode{
		ID: goal.ID, TaskID: task.ID, Kind: core.NodeGoal, Title: goal.Title, CreatedBy: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecordFact(ctx, task.ID, "", "observed", "nginx detected", "test"); err != nil {
		t.Fatal(err)
	}
	nodes, _ := svc.Nodes(ctx, task.ID)
	if len(nodes) != 2 || nodes[0].Kind != core.NodeGoal || nodes[1].Kind != core.NodeFact {
		t.Fatalf("nodes = %+v", nodes)
	}
	if err := svc.AddEdge(ctx, &core.ExplorationEdge{TaskID: task.ID, Src: goal.ID, Dst: nodes[1].ID, Edge: core.EdgeYields}); err != nil {
		t.Fatal(err)
	}
	edges, _ := svc.Edges(ctx, task.ID)
	if len(edges) != 1 || edges[0].Edge != core.EdgeYields {
		t.Fatalf("edges = %+v", edges)
	}

	// asset chain + dedup through Observe
	leaf, created, err := svc.Observe(ctx, task.ID, companyID, "https://api.integration.test/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if !created || leaf.Kind != core.AssetEndpoint || leaf.ParentID == "" {
		t.Fatalf("leaf = %+v created=%v", leaf, created)
	}
	leaf2, created2, err := svc.Observe(ctx, task.ID, companyID, "HTTPS://API.INTEGRATION.TEST/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if created2 || leaf2.ID != leaf.ID {
		t.Fatalf("dedup failed: %+v created=%v", leaf2, created2)
	}
	assets, _ := svc.Assets(ctx, companyID)
	if len(assets) != 4 {
		t.Fatalf("want 4 assets in chain, got %d", len(assets))
	}

	// anchors
	if err := svc.LinkAnchor(ctx, task.ID, nodes[0].ID, leaf.ID); err != nil {
		t.Fatal(err)
	}
	anchors, _ := st.ListAnchors(ctx, task.ID)
	if len(anchors[nodes[0].ID]) != 1 {
		t.Fatalf("anchors = %+v", anchors)
	}

	// coverage + traces reference an intent (uuid FK): create one.
	var intentID string
	if err := st.db.QueryRowContext(ctx,
		`INSERT INTO engine.intents (task_id, objective) VALUES ($1, 'coverage intent') RETURNING id`,
		task.ID).Scan(&intentID); err != nil {
		t.Fatal(err)
	}

	// coverage
	if err := svc.MarkCoverage(ctx, task.ID, leaf.ID, intentID, core.CoverageTested); err != nil {
		t.Fatal(err)
	}
	cov, _ := svc.Coverage(ctx, task.ID)
	if len(cov) != 1 || cov[0].State != core.CoverageTested || cov[0].LastIntentID != intentID {
		t.Fatalf("coverage = %+v", cov)
	}

	// traces + search
	payload, _ := json.Marshal(map[string]any{"url": "https://integration.test/admin"})
	if err := svc.AddTrace(ctx, &core.Trace{TaskID: task.ID, IntentID: intentID, Role: "worker-1", Kind: "tool", Tool: "http", Payload: payload}); err != nil {
		t.Fatal(err)
	}
	hits, err := svc.SearchTraces(ctx, task.ID, "admin", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Tool != "http" {
		t.Fatalf("trace search = %+v", hits)
	}
	recent, _ := svc.Traces(ctx, task.ID, 10)
	if len(recent) != 1 {
		t.Fatalf("recent traces = %d", len(recent))
	}

	// hypotheses
	h := &core.Hypothesis{TaskID: task.ID, Statement: "admin panel is exposed"}
	if err := svc.AddHypothesis(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetHypothesis(ctx, task.ID, h.ID, core.HypothesisSupported, "200 OK"); err != nil {
		t.Fatal(err)
	}
	hyps, _ := svc.Hypotheses(ctx, task.ID)
	if len(hyps) != 1 || hyps[0].Status != core.HypothesisSupported || hyps[0].Evidence != "200 OK" {
		t.Fatalf("hypotheses = %+v", hyps)
	}

	// events
	events, _ := st.ListEvents(ctx, task.ID, 10)
	if len(events) == 0 {
		t.Fatal("task events were not persisted")
	}

	// finish
	if err := svc.SetStatus(ctx, task.ID, core.TaskDone, core.ReasonGoalProved); err != nil {
		t.Fatal(err)
	}
	done, _ := svc.Task(ctx, task.ID)
	if done.Status != core.TaskDone || done.TerminalReason != core.ReasonGoalProved || done.FinishedAt.IsZero() {
		t.Fatalf("finished task = %+v", done)
	}
	_ = run
}
