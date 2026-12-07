package web

import (
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// On the SQLite escape hatch the v2 engine schema does not exist. Wiring must
// stay empty so /api/v2 reports 503 (the console's Postgres notice) instead of
// the routes silently disappearing behind a 404.
func TestAttachV2SQLiteIsNoop(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if st.IsPostgres() {
		t.Fatal("test store unexpectedly reports PostgreSQL")
	}
	srv := NewWithToken(st, "", "")
	srv.AttachV2(st, t.TempDir())
	if srv.V2 != nil {
		t.Fatal("AttachV2 wired engine deps on SQLite")
	}
}
