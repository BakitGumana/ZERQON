package cli

// import-assets (reference parity): one observation per line - a subdomain
// sweep, an amass output, a scope spreadsheet - becomes graph assets with
// the same canonicalization a worker's observation goes through. Dry-run
// previews classify every line without writing; containment drops anything
// outside the engagement's hosts.

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

var importAssetsOpts struct {
	task    string
	file    string
	contain string
	company string
	dryRun  bool
}

var importAssetsCmd = &cobra.Command{
	Use:   "import-assets --task <id> (--file <corpus> | --stdin) [--contain example.com] [--dry-run]",
	Short: "Import an asset corpus into a task's graph (dry-run preview, dedupe, containment)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(importAssetsOpts.task) == "" {
			return fmt.Errorf("need --task <id>")
		}
		var lines []string
		if importAssetsOpts.file != "" {
			data, err := os.ReadFile(importAssetsOpts.file)
			if err != nil {
				return err
			}
			lines = graph.ParseCorpusText(string(data))
		} else if stdinIsPiped() {
			data, rerr := io.ReadAll(cmd.InOrStdin())
			if rerr != nil {
				return rerr
			}
			lines = graph.ParseCorpusText(string(data))
		} else {
			return fmt.Errorf("need --file <corpus> or piped stdin (one asset per line, # comments)")
		}
		if len(lines) == 0 {
			return fmt.Errorf("the corpus carries no observations")
		}

		st, db, err := openEngineStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		svc := graph.New(graph.NewPostgresStore(db))

		var contain []string
		if strings.TrimSpace(importAssetsOpts.contain) != "" {
			for _, c := range strings.Split(importAssetsOpts.contain, ",") {
				if c = strings.TrimSpace(c); c != "" {
					contain = append(contain, c)
				}
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		// CompanyID is the dedup namespace: default to "" because the
		// campaign's own observations run with an empty company (the
		// runtime task carries none), so imports and findings share one set.
		report, err := svc.ImportCorpus(ctx, lines, graph.CorpusOptions{
			TaskID:    importAssetsOpts.task,
			CompanyID: strings.TrimSpace(importAssetsOpts.company),
			Contain:   contain,
			DryRun:    importAssetsOpts.dryRun,
		})
		if err != nil {
			return err
		}

		verb := "imported"
		if report.DryRun {
			verb = "would import"
		}
		fmt.Printf("corpus: %d line(s), %s %d, duplicate %d, contained %d, invalid %d\n",
			report.Total, verb, report.Created, report.Duplicate, report.Contained, report.Invalid)
		for _, row := range report.Lines {
			if row.State == graph.CorpusCreated {
				continue // the interesting rows are the ones needing attention
			}
			fmt.Printf("  line %d %s: %s%s\n", row.Line, row.State, row.Raw, detailOf(row.Reason))
		}
		return nil
	},
}

func detailOf(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

func stdinIsPiped() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice == 0
}

func init() {
	importAssetsCmd.Flags().StringVar(&importAssetsOpts.task, "task", "", "task id whose graph the assets join")
	importAssetsCmd.Flags().StringVar(&importAssetsOpts.file, "file", "", "corpus file (one observation per line, # comments)")
	importAssetsCmd.Flags().StringVar(&importAssetsOpts.contain, "contain", "", "comma-separated host allowlist; observations outside it are dropped")
	importAssetsCmd.Flags().StringVar(&importAssetsOpts.company, "company", "", "dedup namespace (default: the campaign's own namespace)")
	importAssetsCmd.Flags().BoolVar(&importAssetsOpts.dryRun, "dry-run", false, "classify every line without writing")
	_ = importAssetsCmd.MarkFlagRequired("task")
	rootCmd.AddCommand(importAssetsCmd)
}
