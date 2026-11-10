package cli

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

// newScanID generates a fresh scan identifier.
func newScanID() string { return uuid.NewString() }

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate a report from a stored scan",
	RunE: func(cmd *cobra.Command, args []string) error {
		return fmt.Errorf("report generation lands with the report package (Phase 7)")
	},
}

var templatesCmd = &cobra.Command{
	Use:   "templates",
	Short: "Manage detection templates (list/validate/update/run)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return fmt.Errorf("template engine lands in its own phase")
	},
}

var webCmd = &cobra.Command{
	Use:   "web",
	Short: "Start the local web console (127.0.0.1)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return fmt.Errorf("web console lands in Phase 5/6 (FastAPI-equivalent Go API + React UI)")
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
	rootCmd.AddCommand(reportCmd, templatesCmd, webCmd, doctorCmd)
}
