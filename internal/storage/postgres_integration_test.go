//go:build postgres

package storage

// Run against a disposable PostgreSQL database:
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
//	go test -tags postgres ./internal/storage -run TestPostgresRoundTrip

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestPostgresRoundTrip(t *testing.T) {
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	st, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	suffix := fmt.Sprint(time.Now().UnixNano())
	ws := &Workspace{Name: "pg-integration-" + suffix}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	scan := &core.ScanResult{
		ID:          "scan-" + suffix,
		Target:      "https://integration.test",
		Mode:        "safe",
		Status:      "running",
		WorkspaceID: ws.ID,
	}
	if err := st.CreateScan(scan); err != nil {
		t.Fatal(err)
	}
	if err := st.AddAsset(scan.ID, core.Asset{Value: "integration.test", AssetType: "subdomain", Source: "test"}); err != nil {
		t.Fatal(err)
	}
	f := &core.Finding{
		ID:          "finding-" + suffix,
		ScanID:      scan.ID,
		Title:       "Integration finding",
		Severity:    core.SevHigh,
		Verdict:     core.VerdictVulnerable,
		Confidence:  0.9,
		Asset:       "integration.test",
		Module:      "test",
		Fingerprint: "fp-" + suffix,
		CreatedAt:   time.Now(),
		Evidence:    []core.Evidence{{Kind: "diff", Content: "proof"}},
	}
	if err := st.AddFinding(f); err != nil {
		t.Fatal(err)
	}
	findings, err := st.ListFindings(scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].EvidenceRows) != 1 {
		t.Fatalf("findings=%d evidence=%d", len(findings), len(findings[0].EvidenceRows))
	}
	if _, err := st.CountFindings(scan.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Triage(f.Fingerprint, "confirmed", "integration", 0); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScan(scan.ID, "completed"); err != nil {
		t.Fatal(err)
	}
}
