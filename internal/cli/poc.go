package cli

// zerqon poc (P3): compile the finding's bound exchange into runnable
// artifacts - curl, .http, python, nuclei - and optionally auto-minimize
// the request to the fewest bytes that still fire. PostgreSQL only: the
// bound proof lives in the v2 evidence store.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/poc"
	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/BakitGumana/zerqon/internal/web"
)

var pocOpts struct {
	finding  string
	out      string
	minimize bool
	insecure bool
}

var pocCmd = &cobra.Command{
	Use:   "poc",
	Short: "Compile a finding's bound exchange into runnable PoC artifacts (curl, .http, python, nuclei) - optionally auto-minimized",
	RunE:  runPoc,
}

func init() {
	pocCmd.Flags().StringVar(&pocOpts.finding, "finding", "", "finding id (required)")
	pocCmd.Flags().StringVar(&pocOpts.out, "out", "", "write artifacts here (default: zerqon-runs/poc/<finding>/)")
	pocCmd.Flags().BoolVar(&pocOpts.minimize, "minimize", false, "auto-minimize: bounded greedy search for the fewest bytes that still fire (replays against the live target)")
	pocCmd.Flags().BoolVar(&pocOpts.insecure, "insecure", false, "allow replay against origins with untrusted certificates")
	_ = pocCmd.MarkFlagRequired("finding")
	rootCmd.AddCommand(pocCmd)
}

func runPoc(cmd *cobra.Command, args []string) error {
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if !st.IsPostgres() {
		return fmt.Errorf("zerqon poc needs PostgreSQL (ZERQON_DB=postgres) - the v2 evidence store is where bound proof lives")
	}
	db := st.SQL()
	ts := traffic.NewPostgresStore(db, traffic.NewBlobStore(web.DefaultTrafficBlobDir()))
	v := evidence.NewVerifier(evidence.NewPostgresStore(db), ts, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	f, err := v.Store().GetFinding(ctx, pocOpts.finding)
	if err != nil {
		return fmt.Errorf("poc: finding: %w", err)
	}
	rows, err := v.Store().ListEvidence(ctx, pocOpts.finding)
	if err != nil {
		return fmt.Errorf("poc: evidence: %w", err)
	}
	// The first bound attack exchange is the PoC source.
	var rawReq []byte
	var recordedURL string
	for i := range rows {
		if rows[i].Control || rows[i].TrafficID == "" {
			continue
		}
		if rec, req, _, gerr := ts.Get(ctx, rows[i].TrafficID); gerr == nil {
			rawReq, recordedURL = req, rec.URL
			break
		}
	}
	if len(rawReq) == 0 {
		return fmt.Errorf("poc: finding %s carries no bound exchange to compile", pocOpts.finding)
	}
	req, err := poc.ParseRequest(rawReq)
	if err != nil {
		return err
	}
	if recordedURL != "" {
		if err := req.SetOrigin(recordedURL); err != nil {
			return err
		}
	}

	var m *poc.Minimized
	if pocOpts.minimize {
		fmt.Println("minimizing: re-firing candidates against the live target...")
		fire := func(raw []byte) (bool, error) {
			rawResp, _, _, rerr := traffic.ReplayWith(ctx, raw,
				traffic.ReplayOptions{URL: req.URL, Insecure: pocOpts.insecure})
			if rerr != nil {
				return false, rerr // Minimize skips a candidate, but reports it for the original
			}
			// "Still fires" = the bound quote survives in the fresh body.
			for i := range rows {
				if !rows[i].Control && rows[i].Quote != "" {
					return strings.Contains(string(rawResp), rows[i].Quote), nil
				}
			}
			return false, nil
		}
		m, err = poc.Minimize(req, fire)
		if err != nil {
			return fmt.Errorf("poc: minimize: %w", err)
		}
		fmt.Printf("minimized: %d -> %d bytes (%d removed, %d header(s) dropped)\n",
			len(m.Original), len(m.Minimized), m.RemovedBytes, len(m.DroppedHeaders))
	}

	artifacts := poc.Compile(req)
	if m != nil {
		artifacts = m.Artifacts
		artifacts = append(artifacts, poc.Artifact{Kind: "minimized-request", Content: m.Minimized})
	}
	out := pocOpts.out
	if out == "" {
		out = filepath.Join("zerqon-runs", "poc", pocOpts.finding)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	ext := map[string]string{"curl": "sh", "http": "http", "python": "py", "nuclei": "yaml", "minimized-request": "txt"}
	fmt.Printf("PoC artifacts for %q (%s):\n", f.Title, pocOpts.finding)
	for _, a := range artifacts {
		path := filepath.Join(out, a.Kind+"."+ext[a.Kind])
		if err := os.WriteFile(path, []byte(a.Content), 0o600); err != nil {
			return err
		}
		fmt.Printf("  %s\n", path)
	}
	if m != nil {
		meta, _ := json.MarshalIndent(map[string]any{
			"original": m.Original, "minimized": m.Minimized,
			"removed_bytes": m.RemovedBytes, "dropped_headers": m.DroppedHeaders,
		}, "", "  ")
		metaPath := filepath.Join(out, "minimize.json")
		if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
			return err
		}
		fmt.Printf("  %s\n", metaPath)
	}
	return nil
}
