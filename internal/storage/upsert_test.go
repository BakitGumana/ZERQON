package storage

import (
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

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
