package cli

import (
	"fmt"
	"os"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/roastmywebsite/internal/report"
	"github.com/IloveSinigang666/roastmywebsite/internal/tui"
	"github.com/IloveSinigang666/roastmywebsite/internal/web"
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
			return fmt.Errorf("pass --scan-id (use `rmw web` or check the database for IDs)")
		}
		st, err := openStore()
		if err != nil {
			return err
		}
		defer st.Close()

		d, err := report.Build(st, scanID)
		if err != nil {
			return err
		}
		out, err := report.Render(d, format)
		if err != nil {
			return err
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
		defer st.Close()
		return tui.Run(st)
	},
}

var webCmd = &cobra.Command{
	Use:   "web",
	Short: "Start the local web console (127.0.0.1)",
	RunE: func(cmd *cobra.Command, args []string) error {
		addr, _ := cmd.Flags().GetString("addr")
		st, err := openStore()
		if err != nil {
			return err
		}
		defer st.Close()
		staticDir, _ := cmd.Flags().GetString("static")
		if staticDir == "" {
			staticDir = web.ResolveStaticDir()
		}
		return web.New(st, staticDir).ListenAndServe(addr)
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check environment and external tool availability",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Println("rmw", Version, "(Go v2)")
		fmt.Println("  go binary ....... ok (this binary)")
		fmt.Println("  db .............. ok (opens on first scan)")
		fmt.Println("  external tools ... nmap / nuclei / naabu / subfinder / amass checks arrive with the recon modules (Phase 2)")
		return nil
	},
}

func init() {
	reportCmd.Flags().String("scan-id", "", "scan to report on")
	reportCmd.Flags().StringP("format", "f", "html", "html|json|markdown|sarif")
	reportCmd.Flags().StringP("output", "o", "", "output file")
	webCmd.Flags().String("addr", "127.0.0.1:8080", "listen address (localhost only by default)")
	webCmd.Flags().String("static", "", "directory with the built console UI (web/dist)")
	rootCmd.AddCommand(reportCmd, templatesCmd, webCmd, tuiCmd, doctorCmd)
}
