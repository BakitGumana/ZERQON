package cli

// zerqon bench (v4 C2, register H-01/H-13): the measurement rig. Runs the
// full pipeline against a live, labeled target and scores per-class
// precision/recall. Every coverage module merges ONLY with a measured
// P/R from this command - no benchmark, no merge.

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/bench"
)

var benchOpts struct {
	corpus   string
	out      string
	paranoid bool
	timeout  int
	caseName string
	fixture  bool
}

var benchCmd = &cobra.Command{
	Use:   "bench --corpus <dir> [--fixture | --target <url>]",
	Short: "Score the scanner against a labeled corpus (per-class precision/recall)",
	RunE: func(cmd *cobra.Command, args []string) error {
		cases, err := bench.LoadCases(benchOpts.corpus)
		if err != nil {
			return err
		}
		if benchOpts.caseName != "" {
			var filtered []bench.Case
			for _, c := range cases {
				if c.Name == benchOpts.caseName {
					filtered = append(filtered, c)
				}
			}
			if len(filtered) == 0 {
				return fmt.Errorf("bench: case %q not found in corpus", benchOpts.caseName)
			}
			cases = filtered
		}
		// --fixture: the built-in vulnerable target. One deterministic lab,
		// so the corpus numbers are reproducible on any machine.
		var fixture *bench.Fixture
		if benchOpts.fixture {
			fixture, err = bench.StartFixture()
			if err != nil {
				return fmt.Errorf("bench: fixture: %w", err)
			}
			defer func() { _ = fixture.Close() }()
			for i := range cases {
				cases[i].Target = fixture.URL
			}
			fmt.Printf("bench: fixture up at %s\n", fixture.URL)
		}
		var reports []bench.Report
		for _, c := range cases {
			// a case file may pin its own target; --target overrides
			if targetFlag := cmd.Flags().Lookup("target"); targetFlag != nil && targetFlag.Changed && !benchOpts.fixture {
				t, _ := cmd.Flags().GetString("target")
				c.Target = t
			}
			fmt.Printf("bench: running case %q against %s (mode %s)...\n", c.Name, c.Target, c.Mode)
			rep, rerr := bench.RunCase(cmd.Context(), c, benchOpts.paranoid, time.Duration(benchOpts.timeout)*time.Second)
			if rerr != nil {
				return rerr
			}
			reports = append(reports, *rep)
			fmt.Printf("  recall %.0f%%  precision %.0f%%  findings %d  requests %d  (%.1fs)\n",
				rep.Recall*100, rep.Precision*100, rep.Findings, rep.Requests, rep.DurationSec)
			for _, cls := range rep.Classes {
				status := "ok"
				if len(cls.Missed) > 0 {
					status = fmt.Sprintf("MISSED %d", len(cls.Missed))
				}
				fmt.Printf("    %-22s %d/%d recalled [%s]\n", cls.Class, cls.Recalled, cls.Positive, status)
			}
			for _, n := range rep.Negatives {
				status := "silent (ok)"
				if n.Hit {
					status = fmt.Sprintf("FIRED: %s - %s", n.Module, n.Finding)
				}
				fmt.Printf("    negative %-20s %s\n", n.Path, status)
			}
			for _, fn := range rep.FN {
				fmt.Printf("    FN: class=%q path=%q note=%s\n", fn.Class, fn.Path, fn.Note)
			}
			for _, fp := range rep.FPFindings {
				fmt.Printf("    FP: module=%s kind=%s asset=%s (%s)\n", fp["module"], fp["kind"], fp["asset"], fp["title"])
			}
			fmt.Printf("    stage waterfall: %v\n", rep.Kills)
		}
		// The aggregate every rate is quoted from: totals + denominators +
		// Wilson 95% bounds. A headline number without its interval is noise.
		agg := bench.AggregateReports(reports)
		fmt.Printf("\naggregate: %d case(s) - recall %d/%d = %.0f%% [wilson95 %.0f%%–%.0f%%]\n",
			agg.Cases, agg.Recalled, agg.PositiveLabels, agg.Recall*100, agg.RecallLo*100, agg.RecallHi*100)
		fmt.Printf("  precision %d/%d = %.0f%% [wilson95 %.0f%%–%.0f%%]\n",
			agg.TotalFindings-agg.FPFindings, agg.TotalFindings, agg.Precision*100, agg.PrecisionLo*100, agg.PrecisionHi*100)
		fmt.Printf("  negatives: %d/%d fired (%.0f%%)  requests/finding %.1f  wall %.1fs\n",
			agg.NegativeHits, agg.NegativeLabels, agg.FPRate*100, agg.RequestsPerFinding, agg.DurationSec)
		if benchOpts.out != "" {
			if err := bench.WriteReport(benchOpts.out, reports, agg); err != nil {
				return err
			}
			fmt.Printf("report written: %s\n", benchOpts.out)
		}
		return nil
	},
}

func init() {
	benchCmd.Flags().StringVar(&benchOpts.corpus, "corpus", "", "directory of labeled case files (JSON)")
	benchCmd.Flags().StringVar(&benchOpts.out, "out", "", "write the JSON bench report to this path")
	benchCmd.Flags().BoolVar(&benchOpts.paranoid, "paranoid", false, "recall mode: declined candidates surface as filtered findings")
	benchCmd.Flags().IntVar(&benchOpts.timeout, "timeout", 900, "per-case scan timeout in seconds")
	benchCmd.Flags().StringVar(&benchOpts.caseName, "case", "", "run a single named case from the corpus")
	benchCmd.Flags().BoolVar(&benchOpts.fixture, "fixture", false, "run against the built-in vulnerable fixture (deterministic lab)")
	benchCmd.Flags().String("target", "", "override the target URL from the case files")
	_ = benchCmd.MarkFlagRequired("corpus")
	rootCmd.AddCommand(benchCmd)
}
