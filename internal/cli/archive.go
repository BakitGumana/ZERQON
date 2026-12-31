package cli

// zerqon archive (governance F): one engagement, one file. Export zips the
// task's engine rows (schema-discovered) + traffic blobs with a SHA-256
// manifest, an environment pin (binary build + worker image digest) and a
// deterministic replay digest; import verifies hashes and restores rows
// idempotently; replay re-derives the engagement digest and checks the pin
// without a model or a target (P11).
// PostgreSQL only - the engine schema is the archive's source of truth.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/archive"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/BakitGumana/zerqon/internal/web"
)

var archiveOpts struct {
	task string
	out  string
	file string
	dest string
}

var archiveReplayOpts struct {
	image          string
	expectDigest   string
	skipImageCheck bool
	allowUnpinned  bool
	requireCommit  bool
	jsonOut        bool
}

var archiveCmd = &cobra.Command{
	Use:   "archive",
	Short: "Export, import, or deterministically replay one engagement archive",
}

var archiveExportCmd = &cobra.Command{
	Use:   "export --task <id> --out <file>",
	Short: "Write one task's archive zip (manifest + SHA-256 per entry + image pin + replay digest)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if archiveOpts.out == "" {
			return fmt.Errorf("archive: --out required (the zip to write)")
		}
		st, db, err := openEngineStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()

		a := &archive.Archiver{
			DB:           db,
			Blobs:        traffic.NewBlobStore(web.DefaultTrafficBlobDir()),
			ImageRef:     sandbox.WorkerImageFromEnv(),
			ResolveImage: archive.DockerImageDigest,
		}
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
		fmt.Printf("archive: task %s -> %s\n", sum.TaskID, archiveOpts.out)
		for t, n := range sum.Tables {
			if n > 0 {
				fmt.Printf("  %-28s %d row(s)\n", t, n)
			}
		}
		fmt.Printf("  blobs %d, missing %d, wall %.1fs\n", sum.Blobs, len(sum.Missing), sum.Duration.Seconds())
		fmt.Printf("  manifest sha256: %s\n", sum.ManifestSHA256)
		if sum.ReplayDigest != "" {
			fmt.Printf("  replay digest:   %s\n", sum.ReplayDigest)
		}
		if sum.Pin.WorkerImageDigest != "" {
			fmt.Printf("  worker image:    %s (%s)\n", sum.Pin.WorkerImage, sum.Pin.WorkerImageDigest)
		} else if sum.Pin.WorkerImage != "" {
			fmt.Printf("  worker image:    %s (UNPINNED - no digest resolved)\n", sum.Pin.WorkerImage)
		} else {
			fmt.Println("  worker image:    UNPINNED")
		}
		for _, w := range sum.Warnings {
			fmt.Printf("  warning:         %s\n", w)
		}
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
		fmt.Printf("archive: task %s restored (manifest %s)\n", sum.TaskID, sum.ManifestSHA256)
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

var archiveReplayCmd = &cobra.Command{
	Use:   "replay --file <zip>",
	Short: "Deterministically replay an archive: verify hashes, rebuild the engagement digest, check the pinned image",
	RunE: func(cmd *cobra.Command, args []string) error {
		if archiveOpts.file == "" {
			return fmt.Errorf("archive: --file required (the zip to replay)")
		}
		opts := archive.ReplayOptions{
			ImageRef:             archiveReplayOpts.image,
			SkipImageCheck:       archiveReplayOpts.skipImageCheck,
			AllowUnpinned:        archiveReplayOpts.allowUnpinned,
			RequireCommit:        archiveReplayOpts.requireCommit,
			ExpectManifestSHA256: archiveReplayOpts.expectDigest,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res, err := archive.ReplayFile(ctx, archiveOpts.file, opts)
		if res != nil && archiveReplayOpts.jsonOut {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
		}
		if err != nil {
			return err
		}
		if archiveReplayOpts.jsonOut {
			return nil
		}
		fmt.Printf("archive replay: task %s\n", res.TaskID)
		fmt.Printf("  manifest sha256: %s (verified)\n", res.ManifestSHA256)
		fmt.Printf("  replay digest:   %s (matched: %v)\n", res.ReplayDigest, res.ReplayMatched)
		fmt.Printf("  tables %d, traces %d, exchanges %d, blobs %d\n", res.Tables, res.Traces, res.Exchanges, res.Blobs)
		if res.ImagePinned {
			switch {
			case res.ImageCheckSkipped:
				fmt.Printf("  image pin:       %s = %s (check skipped)\n", res.Pin.WorkerImage, res.Pin.WorkerImageDigest)
			default:
				fmt.Printf("  image pin:       %s = %s (matched local %s)\n", res.ImageRef, res.Pin.WorkerImageDigest, res.ImageDigest)
			}
		} else {
			fmt.Printf("  image pin:       none recorded (%s)\n", func() string {
				if res.UnpinnedAllowed {
					return "allowed by --allow-unpinned"
				}
				return "refused"
			}())
		}
		if !opts.RequireCommit {
			return nil
		}
		fmt.Printf("  binary commit:   %s (matched archive %s)\n", res.BinaryCommit, res.Pin.Commit)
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
	archiveReplayCmd.Flags().StringVar(&archiveReplayOpts.image, "image", "", "local image ref to resolve (default: the archive's pinned ref); resolved digest must match the pin")
	archiveReplayCmd.Flags().StringVar(&archiveReplayOpts.expectDigest, "expect-digest", "", "require the manifest's SHA-256 to equal this externally pinned digest")
	archiveReplayCmd.Flags().BoolVar(&archiveReplayOpts.skipImageCheck, "skip-image-check", false, "skip resolving/verifying the pinned worker image locally")
	archiveReplayCmd.Flags().BoolVar(&archiveReplayOpts.allowUnpinned, "allow-unpinned", false, "permit replaying an archive that recorded no worker image digest")
	archiveReplayCmd.Flags().BoolVar(&archiveReplayOpts.requireCommit, "require-commit", false, "fail unless the running binary's git commit matches the archive's recorded commit")
	archiveReplayCmd.Flags().BoolVar(&archiveReplayOpts.jsonOut, "json", false, "print the replay result as JSON")
	archiveCmd.AddCommand(archiveExportCmd, archiveImportCmd, archiveReplayCmd)
	rootCmd.AddCommand(archiveCmd)
}
