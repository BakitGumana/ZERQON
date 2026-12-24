package web

// The archive routes (governance F): download one task's engagement
// archive, upload one back. PostgreSQL only - the engine schema is the
// archive's source of truth.

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/archive"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// v2TaskArchive streams the task's archive zip (Content-Disposition set;
// the console downloads it, the operator cold-stores it).
func (s *Server) v2TaskArchive(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || s.Store == nil || !s.Store.IsPostgres() {
		s.v2Unavailable(w)
		return
	}
	taskID := r.PathValue("id")
	a := &archive.Archiver{DB: s.Store.SQL(), Blobs: traffic.NewBlobStore(DefaultTrafficBlobDir())}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "zerqon-task-"+taskID+".zip"))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if _, err := a.Export(ctx, taskID, w); err != nil {
		// Headers are already sent; a late failure must be visible in the
		// body the client receives.
		_, _ = fmt.Fprintf(w, "\n[archive error: %v]\n", err)
		return
	}
}

// v2ArchiveImport accepts an uploaded archive zip and restores it.
func (s *Server) v2ArchiveImport(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || s.Store == nil || !s.Store.IsPostgres() {
		s.v2Unavailable(w)
		return
	}
	a := &archive.Archiver{DB: s.Store.SQL(), Blobs: traffic.NewBlobStore(DefaultTrafficBlobDir())}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	sum, err := a.Import(ctx, http.MaxBytesReader(w, r.Body, 2<<30))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}
