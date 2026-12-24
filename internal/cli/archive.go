package cli

// zerqon archive (governance F): one engagement, one file. Export zips the
// task's engine rows (schema-discovered) + traffic blobs with a SHA-256
// manifest; import verifies hashes and restores rows idempotently.
// PostgreSQL only - the engine schema is the archive's source of truth.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/archive"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
	"github.com/IloveSinigang666/zerqon/internal/web"
)

var archiveOpts struct {
	task string
	out  string
	file string
	dest string
}

var archiveCmd = &cobra.Command{
	Use:   "archive",
	Short: "Export or import one engagement as a self-verifying archive",
}

var archiveExportCmd = &cobra.Command{
	Use:   "export --task <id> --out <file>",
	Short: "Write one task's archive zip (manifest + SHA-256 per entry)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if archiveOpts.out == "" {
			return fmt.Errorf("archive: --out required (the zip to write)")
		}
		st, db, err := openEngineStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()

		a := &archive.Archiver{DB: db, Blobs: traffic.NewBlobStore(web.DefaultTrafficBlobDir())}
		f, err := os.Create(archiveOpts.out)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		sum, err := a.Export(ctx, archiveOpts.task, f)
		if err != nil {
			return err
		}
		fmt.Printf("archive: task %s → %s\n", sum.TaskID, archiveOpts.out)
		for t, n := range sum.Tables {
			if n > 0 {
				fmt.Printf("  %-28s %d row(s)\n", t, n)
			}
		}
		fmt.Printf("  blobs %d, missing %d, wall %.1fs\n", sum.Blobs, len(sum.Missing), sum.Duration.Seconds())
		if len(sum.Missing) > 0 {
			fmt.Println("  missing blobs (referenced but not archived):")
			for _, m := range sum.Missing {
				fmt.Println("   ", m)
			}
		}
		// Optional cold-copy through the Destination seam.
		if archiveOpts.dest != "" {
			if err := archive.CopyTo(ctx, archiveOpts.out, archive.DestinationFor(archiveOpts.dest)); err != nil {
				return err
			}
			fmt.Printf("archive: copied to %s\n", archiveOpts.dest)
		}
		return nil
	},
}

var archiveImportCmd = &cobra.Command{
	Use:   "import --file <zip>",
	Short: "Verify an archive's hashes and restore its rows (idempotent)",
	RunE: func(cmd *cobra.Command, args []string) error {
		st, db, err := openEngineStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()

		a := &archive.Archiver{DB: db, Blobs: traffic.NewBlobStore(web.DefaultTrafficBlobDir())}
		f, err := os.Open(archiveOpts.file)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		sum, err := a.Import(ctx, f)
		if err != nil {
			return err
		}
		fmt.Printf("archive: task %s restored\n", sum.TaskID)
		for t, n := range sum.Tables {
			fmt.Printf("  %-28s %d row(s) inserted\n", t, n)
		}
		fmt.Printf("  skipped %d, blobs %d, wall %.1fs\n", sum.Skipped, sum.Blobs, sum.Duration.Seconds())
		for _, e := range sum.Errors {
			fmt.Println("  ", e)
		}
		return nil
	},
}

func openEngineStore() (*storage.Store, *sql.DB, error) {
	st, err := openStore()
	if err != nil {
		return nil, nil, err
	}
	if !st.IsPostgres() {
		return nil, nil, fmt.Errorf("archive needs PostgreSQL (ZERQON_DB=postgres) - the engine schema is the archive's source")
	}
	db := st.SQL()
	return st, db, nil
}

func init() {
	archiveCmd.PersistentFlags().StringVar(&archiveOpts.task, "task", "", "task id to export")
	archiveCmd.PersistentFlags().StringVar(&archiveOpts.out, "out", "", "output zip path")
	archiveCmd.PersistentFlags().StringVar(&archiveOpts.file, "file", "", "input zip path")
	archiveCmd.PersistentFlags().StringVar(&archiveOpts.dest, "dest", "", "optional cold copy destination (local dir path)")
	_ = archiveExportCmd.MarkFlagRequired("task")
	_ = archiveExportCmd.MarkFlagRequired("out")
	_ = archiveImportCmd.MarkFlagRequired("file")
	archiveCmd.AddCommand(archiveExportCmd, archiveImportCmd)
	rootCmd.AddCommand(archiveCmd)
}
