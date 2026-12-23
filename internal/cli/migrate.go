package cli

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sort"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/spf13/cobra"

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/storage/importer"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

var (
	migrateDSN  string
	migrateFrom string
)

var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Apply PostgreSQL migrations and import the legacy SQLite database",
}

var migrateUpCmd = &cobra.Command{
	Use:   "up",
	Short: "Apply every pending PostgreSQL migration",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		db, err := openMigrateDB(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()

		before, _ := migrate.Applied(ctx, db)
		if err := migrate.Apply(ctx, db, dbschema.Migrations, "migrations"); err != nil {
			return err
		}
		after, err := migrate.Applied(ctx, db)
		if err != nil {
			return err
		}
		var newly []string
		for v := range after {
			if !before[v] {
				newly = append(newly, v)
			}
		}
		sort.Strings(newly)
		applied := 0
		for _, v := range newly {
			fmt.Println("applied", v)
			applied++
		}
		if applied == 0 {
			fmt.Println("database is up to date")
		}
		return nil
	},
}

var migrateStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show which migrations are applied",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		db, err := openMigrateDB(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()

		applied, err := migrate.Applied(ctx, db)
		if err != nil {
			return err
		}
		entries, err := dbschema.Migrations.ReadDir("migrations")
		if err != nil {
			return err
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			mark := "pending"
			if applied[n] {
				mark = "applied"
			}
			fmt.Printf("%-10s %s\n", mark, n)
		}
		return nil
	},
}

var migrateImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Copy the legacy SQLite database into PostgreSQL",
	RunE: func(cmd *cobra.Command, args []string) error {
		from := strings.TrimSpace(migrateFrom)
		if from == "" {
			p, err := storage.DefaultSQLitePath()
			if err != nil {
				return err
			}
			from = p
		}
		if _, err := os.Stat(from); err != nil {
			return fmt.Errorf("sqlite source: %w", err)
		}
		ctx := context.Background()
		reports, err := importer.Import(ctx, from, effectiveDSN(), func(r importer.Report) {
			fmt.Printf("  %-24s %d rows\n", r.Table, r.Rows)
		})
		if err != nil {
			return err
		}
		total := 0
		for _, r := range reports {
			total += r.Rows
		}
		fmt.Printf("imported %d rows across %d tables from %s\n", total, len(reports), from)
		return nil
	},
}

func init() {
	migrateCmd.PersistentFlags().StringVar(&migrateDSN, "dsn", "",
		"PostgreSQL DSN (default: ZERQON_PG_DSN or ZERQON_PG_* variables)")
	migrateImportCmd.Flags().StringVar(&migrateFrom, "from", "",
		"SQLite database path (default: the legacy zerqon.db location)")
	migrateCmd.AddCommand(migrateUpCmd, migrateStatusCmd, migrateImportCmd)
	rootCmd.AddCommand(migrateCmd)
}

func effectiveDSN() string {
	if strings.TrimSpace(migrateDSN) != "" {
		return migrateDSN
	}
	return storage.PostgresDSN()
}

func openMigrateDB(ctx context.Context) (*sql.DB, error) {
	db, err := sql.Open("pgx", effectiveDSN())
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	return db, nil
}
