package web

// Production wiring for the v2 engine read surface. The engine schema is
// PostgreSQL-only; on the SQLite escape hatch nothing is attached and the
// /api/v2 endpoints answer 503 (the console shows the Postgres notice).

import (
	"log"
	"path/filepath"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// DefaultTrafficBlobDir is where raw request/response blobs are kept when the
// console wires the traffic store from PostgreSQL.
func DefaultTrafficBlobDir() string {
	return filepath.Join("data", "traffic", "_blobs")
}

// AttachV2 connects the autonomous-engine stores to the console when st is
// backed by PostgreSQL. It is a no-op for SQLite, so the v1 scanner keeps
// working and /api/v2 correctly reports unavailable instead of 404.
func (s *Server) AttachV2(st *storage.Store, blobDir string) {
	if s == nil || st == nil || !st.IsPostgres() {
		return
	}
	db := st.SQL()
	interceptStore := storage.NewInterceptPostgresStore(db)

	// LLM profiles: keys are sealed under the machine-local keys dir
	// (auth.DefaultKeysDir - never CWD-relative: a launcher starting the
	// console from another folder must not derive a different sealing key
	// from the same database). A missing or wrong key is not startup-fatal
	// here - the profiles routes surface it - but it must be LOUD: a silent
	// nil reads as "PostgreSQL required" on the chat screen.
	var llmStore storage.LLMProfileStore
	var secrets *auth.SecretsStore
	if key, kerr := auth.LoadOrCreateKey(auth.DefaultKeysDir()); kerr != nil {
		log.Printf("v2 wiring: llm profiles disabled - secrets key: %v", kerr)
	} else if sealer, serr := auth.NewSecretsStore(db, key); serr != nil {
		log.Printf("v2 wiring: llm profiles disabled - secrets store: %v", serr)
	} else {
		llmStore = storage.NewLLMProfilePostgresStore(db, sealer)
		secrets = sealer
	}

	s.V2 = &V2Deps{
		Graph:    graph.New(graph.NewPostgresStore(db)),
		Evidence: evidence.NewPostgresStore(db),
		Traffic:  traffic.NewPostgresStore(db, traffic.NewBlobStore(blobDir)),
		// The canonical assessment graph (autonomous v2): campaigns run
		// strict and record attempts/evidence/coverage here; the read API
		// below serves the same rows.
		Knowledge: knowledge.New(knowledge.NewPostgresStore(db)),
		Intercept: interceptStore,
		Approvals: policy.NewConsoleApprovals(approvalsSink{interceptStore}, approvalTimeout()),
		Rewrites:  storage.NewRewritePostgresStore(db),
		Platform:  storage.NewTaskPlatformPostgresStore(db),
		LLM:       llmStore,
		Chat:      storage.NewChatPostgresStore(db),
		Secrets:   secretsOrNil(secrets),
	}
	// Governance D2: the hourly retention sweep (ZERQON_TRAFFIC_RETENTION_
	// DAYS; 0 = keep forever). Bound evidence is never pruned.
	s.StartRetentionSweeper()
}

// secretsOrNil returns a true-nil SealedKV when the store is nil, so a missing
// secrets key leaves V2Deps.Secrets == nil instead of a typed-nil interface
// that would read as present.
func secretsOrNil(s *auth.SecretsStore) auth.SealedKV {
	if s == nil {
		return nil
	}
	return s
}
