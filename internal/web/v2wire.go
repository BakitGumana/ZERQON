package web

// Production wiring for the v2 engine read surface. The engine schema is
// PostgreSQL-only; on the SQLite escape hatch nothing is attached and the
// /api/v2 endpoints answer 503 (the console shows the Postgres notice).

import (
	"path/filepath"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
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
	s.V2 = &V2Deps{
		Graph:     graph.New(graph.NewPostgresStore(db)),
		Evidence:  evidence.NewPostgresStore(db),
		Traffic:   traffic.NewPostgresStore(db, traffic.NewBlobStore(blobDir)),
		Intercept: interceptStore,
		Approvals: policy.NewConsoleApprovals(approvalsSink{interceptStore}, approvalTimeout()),
	}
}
