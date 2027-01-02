package storage

import (
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// Parallel passes reporting one finding store it once, and one of them is
// told it was new.
func TestUpsertFindingStoresAParallelReportOnce(t *testing.T) {
	st, err := OpenFile(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateScan(&core.ScanResult{ID: "s", Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	const findings, passes = 30, 8
	var created atomic.Int32
	for n := 0; n < findings; n++ {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < passes; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, uerr := st.UpsertFinding(&core.Finding{ScanID: "s", Title: "Open admin", Severity: core.SevHigh,
					Fingerprint: fmt.Sprint("fp", n)})
				if uerr != nil {
					t.Error(uerr)
				}
				if ok {
					created.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	all, err := st.ListFindings("s")
	if err != nil || len(all) != findings || created.Load() != findings {
		t.Fatalf("stored %d rows, %d called new, err=%v, want %d of each", len(all), created.Load(), err, findings)
	}
}

// A transaction that reads and then writes must survive another writer in
// between. When it could not, merging a repeated finding failed with "database
// is locked" and the report was lost.
func TestReadThenWriteSurvivesAnotherWriter(t *testing.T) {
	st, err := OpenFile(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // read-only after commit
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	other := make(chan error, 1)
	go func() {
		other <- st.CreateScan(&core.ScanResult{ID: "other", Target: "https://t.example", Mode: "v2", Status: "running"})
	}()
	// The other writer either gets in now or is made to wait for this one.
	var otherErr error
	finished := false
	select {
	case otherErr = <-other:
		finished = true
	case <-time.After(200 * time.Millisecond):
	}
	if _, err := tx.Exec(`DELETE FROM scans WHERE id = ?`, "none"); err != nil {
		t.Fatalf("write after read: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !finished {
		otherErr = <-other
	}
	if otherErr != nil {
		t.Fatalf("other writer: %v", otherErr)
	}
}
