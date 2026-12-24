package cli

// `zerqon analyze` (phase 1): the advisory local-AI review over a stored
// scan. It reads evidence from the database, asks the local model for one
// JSON opinion per finding, and stores it beside the finding. It never
// sends a request to the target and never changes a verdict.

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

var analyzeOpts struct {
	scanID   string
	deep     bool
	force    bool
	all      bool
	plan     bool
	url      string
	model    string
	features string
	timeout  int
	budget   int
}

var analyzeCmd = &cobra.Command{
	Use:   "analyze --scan-id <id>",
	Short: "Run the advisory local-AI review over a stored scan",
	RunE:  runAnalyze,
}

func runAnalyze(cmd *cobra.Command, _ []string) error {
	if strings.TrimSpace(analyzeOpts.scanID) == "" {
		return fmt.Errorf("pass --scan-id (find ids with `zerqon web` → History, or zerqon report --scan-id)")
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return err
	}
	applyLLMFlagOverrides(cmd, &cfg)
	if analyzeOpts.url != "" {
		cfg.BaseURL = analyzeOpts.url
	}
	if analyzeOpts.model != "" {
		cfg.Model = analyzeOpts.model
	}
	if analyzeOpts.features != "" {
		setFeatures(&cfg.Features, strings.Split(analyzeOpts.features, ","))
	}
	if analyzeOpts.timeout > 0 {
		cfg.TimeoutSec = analyzeOpts.timeout
	}
	if analyzeOpts.budget > 0 {
		cfg.BudgetTokens = analyzeOpts.budget
	}
	cfg.Normalize()
	if !cfg.Enabled {
		return fmt.Errorf("local AI is disabled - enable it in Settings → Local AI, or set ZERQON_LLM_ENABLED=1 for this command")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	a, err := analyst.NewFromConfig(st, cfg)
	if err != nil {
		return err
	}
	fmt.Printf("local AI: reviewing %s with %s (advisory only - verdicts never change)\n", analyzeOpts.scanID, a.Model())
	res, err := a.Review(ctx, analyzeOpts.scanID, analyst.Options{
		Deep: analyzeOpts.deep, Force: analyzeOpts.force || analyzeOpts.deep, All: analyzeOpts.all,
	})
	if err != nil {
		return err
	}
	fmt.Printf("local AI: %d analyzed, %d skipped, %d failed, %d tokens", res.Analyzed, res.Skipped, res.Failed, res.Tokens)
	if res.Stopped != "" {
		fmt.Printf(" (stopped: %s)", res.Stopped)
	}
	fmt.Println()
	for _, e := range res.Errors {
		fmt.Printf("  ! %s\n", e)
	}
	if err := printAnalyses(st, analyzeOpts.scanID); err != nil {
		return err
	}

	// phase 4: optional next-step plan (one model call, advisory text only)
	if analyzeOpts.plan {
		if !cfg.Features.Plan {
			return fmt.Errorf("the planner is off - enable it under Settings → Local AI → What it may do")
		}
		fmt.Println("local AI: planning next steps (advisory only - nothing runs automatically)…")
		plan, err := a.Plan(ctx, analyzeOpts.scanID)
		if err != nil {
			return fmt.Errorf("plan: %w", err)
		}
		fmt.Printf("local AI plan: %s\n", plan.Summary)
		for _, step := range plan.Steps {
			fmt.Printf("  [p%d] %s\n", step.Priority, step.Title)
			if step.Why != "" {
				fmt.Printf("        why: %s\n", step.Why)
			}
			if step.How != "" {
				fmt.Printf("        how: %s\n", step.How)
			}
		}
		fmt.Printf("(stored in the scan metadata; view it in the console findings screen)\n")
	}
	return nil
}

// printAnalyses lists the scan's findings with their advisory annotation.
func printAnalyses(st *storage.Store, scanID string) error {
	findings, err := st.ListFindings(scanID)
	if err != nil {
		return err
	}
	shown := 0
	for _, f := range findings {
		if f.Analysis == nil {
			continue
		}
		shown++
		a := f.Analysis
		fmt.Printf("  [%s] p%d %s - %s\n", a.Assessment, a.Priority, f.Title, a.Why)
		for _, c := range a.NextChecks {
			fmt.Printf("        next: %s\n", c)
		}
	}
	if shown == 0 {
		fmt.Println("no analyses stored for this scan")
	}
	return nil
}

func init() {
	analyzeCmd.Flags().StringVar(&analyzeOpts.scanID, "scan-id", "", "stored scan to analyze")
	analyzeCmd.Flags().BoolVar(&analyzeOpts.deep, "deep", false, "use the configured deep-review model - slower, deliberate")
	analyzeCmd.Flags().BoolVar(&analyzeOpts.force, "force", false, "re-analyze findings that already have an analysis")
	analyzeCmd.Flags().BoolVar(&analyzeOpts.all, "all", false, "include vulnerable/filtered findings, not just suspected + inconclusive")
	analyzeCmd.Flags().BoolVar(&analyzeOpts.plan, "plan", false, "also generate the advisory next-step plan (one model call)")
	analyzeCmd.Flags().StringVar(&analyzeOpts.url, "url", "", "endpoint override for this run")
	analyzeCmd.Flags().StringVar(&analyzeOpts.model, "model", "", "model tag override for this run")
	analyzeCmd.Flags().StringVar(&analyzeOpts.features, "features", "", "comma list (triage,report,plan,scraper)")
	analyzeCmd.Flags().IntVar(&analyzeOpts.timeout, "timeout", 0, "per-finding timeout seconds override")
	analyzeCmd.Flags().IntVar(&analyzeOpts.budget, "budget", 0, "token budget override for this run")
	rootCmd.AddCommand(analyzeCmd)
}

// setFeatures turns on the named features, everything else off.
func setFeatures(f *llm.Features, names []string) {
	*f = llm.Features{}
	for _, n := range names {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "triage":
			f.Triage = true
		case "scraper":
			f.Scraper = true
		case "report":
			f.Report = true
		case "plan":
			f.Plan = true
		}
	}
}
