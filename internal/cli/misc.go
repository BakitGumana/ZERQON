package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/modules/vuln"
	"github.com/BakitGumana/zerqon/internal/redact"
	"github.com/BakitGumana/zerqon/internal/report"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/BakitGumana/zerqon/internal/templates"
	"github.com/BakitGumana/zerqon/internal/tui"
	"github.com/BakitGumana/zerqon/internal/web"
)

// newScanID generates a fresh scan identifier.
func newScanID() string { return uuid.NewString() }

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate a report from a stored scan",
	RunE: func(cmd *cobra.Command, args []string) error {
		scanID, _ := cmd.Flags().GetString("scan-id")
		format, _ := cmd.Flags().GetString("format")
		output, _ := cmd.Flags().GetString("output")
		if scanID == "" {
			return fmt.Errorf("pass --scan-id (use `zerqon web` or check the database for IDs)")
		}
		// self-security (v4 G5, H-99): --output is operator input - refuse
		// traversal to arbitrary filesystem writes before anything else
		if strings.Contains(output, "..") || (len(output) > 1 && output[1] == ':') ||
			strings.HasPrefix(output, "/") || strings.HasPrefix(output, "\\") {
			return fmt.Errorf("report --output must be a relative path in the working directory (traversal refused)")
		}
		rawProfile, _ := cmd.Flags().GetString("profile")
		profile, err := redact.ParseProfile(rawProfile)
		if err != nil {
			return err
		}
		st, err := openStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()

		d, err := report.Build(st, scanID)
		if err != nil {
			return err
		}
		// P2 honest negatives: the v2 campaign's tested-and-clean cells
		// ride the report when the knowledge store is present (Postgres).
		if st.IsPostgres() {
			ks := knowledge.New(knowledge.NewPostgresStore(st.SQL()))
			report.AttachTestedClean(d, ks, scanID)
		}
		out, hits, err := report.RenderProfile(d, format, profile)
		if err != nil {
			return err
		}
		if len(hits) > 0 {
			for _, h := range hits {
				fmt.Fprintf(os.Stderr, "  ! line %d: %s\n", h.Line, h.Rule)
			}
			if ok, _ := cmd.Flags().GetBool("allow-unmasked"); !ok {
				return fmt.Errorf("report refused: %d item(s) survived %s masking - review them, or pass --allow-unmasked", len(hits), profile)
			}
		}
		if output == "" {
			fmt.Println(string(out))
			return nil
		}
		if err := os.WriteFile(output, out, 0o600); err != nil {
			return err
		}
		fmt.Printf("report written: %s\n", output)
		return nil
	},
}

var templatesCmd = &cobra.Command{
	Use:   "templates",
	Short: "Manage detection templates (list/validate/update/run)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return fmt.Errorf("template engine lands in its own phase")
	},
}

var tuiCmd = &cobra.Command{
	Use:   "console",
	Short: "Terminal console (bubbletea): run scans and watch them live",
	RunE: func(cmd *cobra.Command, args []string) error {
		st, err := openStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		return tui.Run(st)
	},
}

var webCmd = &cobra.Command{
	Use:   "web",
	Short: "Start the local web console (127.0.0.1)",
	RunE: func(cmd *cobra.Command, args []string) error {
		addr, _ := cmd.Flags().GetString("addr")
		token, _ := cmd.Flags().GetString("token")

		// default addr: random free port on 127.0.0.1 (fixed port only via
		// the explicit flag) - a predictable port is drive-by surface
		if addr == "" {
			p, err := web.FreePort()
			if err != nil {
				return fmt.Errorf("no free port: %w", err)
			}
			addr = fmt.Sprintf("127.0.0.1:%d", p)
		}
		if token == "" {
			token = web.NewLaunchToken()
		}

		// --pg-auto (default off): scripts/CI never spawn Docker; explicit
		// opt-in brings PostgreSQL up the way the double-click launcher does.
		if pgAuto, _ := cmd.Flags().GetBool("pg-auto"); pgAuto {
			if err := web.EnsurePostgresForced(os.Stdout); err != nil {
				// fall through: openStore below reports the precise error
				fmt.Printf("  (auto-start did not succeed: %v)\n", err)
			}
		}

		st, err := openStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		staticDir, _ := cmd.Flags().GetString("static")
		if staticDir == "" {
			staticDir = web.ResolveStaticDir()
		}
		fmt.Printf("  Console ready:  http://%s/?zerqon_token=%s\n", addr, token)
		fmt.Println("  (token required on every API call - restarting generates a new one)")
		srv := web.NewWithToken(st, staticDir, token)
		// The v2 engine schema lives in PostgreSQL; on the SQLite escape hatch
		// the API correctly reports 503 instead of pretending the queue exists.
		srv.AttachV2(st, web.DefaultTrafficBlobDir())
		return srv.ListenAndServe(addr)
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check environment and external tool availability",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Println("zerqon", Version, "(Go v2)")
		fmt.Println("  go binary ....... ok (this binary)")

		// browser availability (browser + dom_xss modules)
		if p, ok := vuln.BrowserPath(); ok {
			fmt.Printf("  browser ......... ok (%s)\n", p)
		} else {
			fmt.Println("  browser ......... MISSING (browser + dom_xss modules will skip; install Chrome or Edge)")
		}

		// user templates
		tmpls, terrs := templates.Load(templates.DefaultDirs()...)
		fmt.Printf("  templates ....... %d loaded", len(tmpls))
		if len(terrs) > 0 {
			fmt.Printf(", %d load error(s)", len(terrs))
		}
		fmt.Println()
		for _, e := range terrs {
			fmt.Printf("    ! %s\n", e)
		}

		// scan database
		if st, err := openStore(); err == nil {
			_ = st.Close()
			where := "postgresql"
			if strings.EqualFold(strings.TrimSpace(os.Getenv("ZERQON_DB")), "sqlite") {
				where = "%APPDATA%\\zerqon\\zerqon.db"
			}
			fmt.Printf("  database ........ ok (%s)\n", where)
		} else {
			fmt.Printf("  database ........ ERROR (%v)\n", err)
		}

		// docker sandbox posture (bash/exec tier + enforced egress)
		printSandboxPosture()
		return nil
	},
}

// printSandboxPosture reports the docker-level facts every sandboxed tier
// depends on: daemon, worker image, egress sidecar image, and network
// headroom (orphan zerqon-task-* networks exhaust docker's address pools).
func printSandboxPosture() {
	d := &sandbox.Docker{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := d.Ping(ctx); err != nil {
		fmt.Printf("  docker daemon ... DOWN (%v)\n", err)
		fmt.Println("                    bash/exec tools refuse; start Docker Desktop, or set ZERQON_SANDBOX=off")
		return
	}
	fmt.Println("  docker daemon ... ok")

	image := sandbox.WorkerImageFromEnv()
	if d.ImageExists(ctx, image) {
		fmt.Printf("  worker image .... ok (%s)\n", image)
	} else {
		fmt.Printf("  worker image .... MISSING (%s) - built automatically on the next campaign; manual: docker build -t %s -f containers/worker/Dockerfile .\n", image, image)
	}
	egressImage := egress.DefaultImage
	if d.ImageExists(ctx, egressImage) {
		fmt.Printf("  egress image .... ok (%s)\n", egressImage)
	} else {
		fmt.Printf("  egress image .... MISSING (%s) - built automatically on the next campaign; manual: docker build -t %s -f containers/egress/Dockerfile .\n", egressImage, egressImage)
	}

	if out, err := exec.Command("docker", "network", "ls", "--format", "{{.Name}}", "--filter", "name=zerqon-task-").Output(); err == nil {
		n := len(strings.Fields(string(out)))
		fmt.Printf("  task networks ... %d (orphans are swept at console startup and hourly; manual: docker network rm $(docker network ls --filter \"name=zerqon-task-\" -q))\n", n)
		if n >= 28 {
			fmt.Println("                    WARNING: docker's default address pools hold ~31 /24s - run the sweep or campaigns will fail to create networks")
		}
	}
}

func init() {
	reportCmd.Flags().String("scan-id", "", "scan to report on")
	reportCmd.Flags().StringP("format", "f", "html", "html|json|markdown|sarif")
	reportCmd.Flags().StringP("output", "o", "", "output file")
	reportCmd.Flags().String("profile", "internal", "redaction: internal (none) | client (credentials, tokens, internal hostnames) | public (also emails, private IPs and the target host; other public hosts stay)")
	reportCmd.Flags().Bool("allow-unmasked", false, "write the report even when the final check still finds sensitive strings")
	webCmd.Flags().String("addr", "", "listen address (default: 127.0.0.1 with a random free port)")
	webCmd.Flags().String("token", "", "per-launch console auth token (auto-generated when omitted)")
	webCmd.Flags().String("static", "", "directory with the built console UI (web/dist)")
	webCmd.Flags().Bool("pg-auto", false, "bring PostgreSQL up automatically (start Docker Desktop + zerqon-pg) before opening")
	rootCmd.AddCommand(reportCmd, templatesCmd, webCmd, tuiCmd, doctorCmd)
}
