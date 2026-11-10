package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// openStore opens the default database location.
func openStore() (*storage.Store, error) { return storage.Open() }

// storeAssetSink persists discovered assets for a known scan ID.
type storeAssetSink struct {
	store  *storage.Store
	scanID string
}

func (s *storeAssetSink) AddAsset(ctx context.Context, mc *core.ModuleContext, a core.Asset) error {
	return s.store.AddAsset(s.scanID, a)
}

// printSummary writes the end-of-scan severity counts to stdout.
func printSummary(result *core.ScanResult, st *storage.Store) {
	counts, _ := st.CountFindings(result.ID)
	fmt.Println()
	fmt.Printf("Scan %s · %s · mode %s · %s\n", shortID(result.ID), result.Target, result.Mode, result.Status)
	if len(counts) == 0 {
		fmt.Println("No findings recorded.")
		return
	}
	for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo} {
		if n := counts[string(sev)]; n > 0 {
			fmt.Printf("  %-8s %d\n", sev, n)
		}
	}
	fmt.Printf("\nUse `rmw report --scan-id %s --format html` to generate a report.\n", shortID(result.ID))
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// jsonOut writes v as indented JSON to a path or stdout.
func jsonOut(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if path == "" || path == "-" {
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
