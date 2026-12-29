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
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

var benchOpts struct {
	corpus   string
	out      string
	paranoid bool
	timeout  int
	caseName string
	fixture  bool
	engine   string // v1 (module pipeline, default) | v2 (autonomous campaign)
	planner  string // v2: llm|auto (the campaign is AI-planned; there is no deterministic mode)
	budget   int64  // v2: task token budget (0 = default)
	goal     string // v2: campaign goal ("" = "assess <target>")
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
		// --engine v2: the subject is the AUTONOMOUS ENGINE. Same labels,
		// same per-class recall/precision - but the campaign plans, runs
		// workers and records what it found. The gate every planner prompt
		// change passes.
		if benchOpts.engine == "v2" {
			return runBenchV2(cmd, cases)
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
	benchCmd.Flags().StringVar(&benchOpts.engine, "engine", "v1", "what to score: v1 (module pipeline) | v2 (autonomous campaign)")
	benchCmd.Flags().StringVar(&benchOpts.planner, "planner", "auto", "v2 engine planner: llm|auto (the campaign is AI-planned)")
	benchCmd.Flags().Int64Var(&benchOpts.budget, "v2-budget", 0, "v2 task token budget (0 = default)")
	benchCmd.Flags().StringVar(&benchOpts.goal, "v2-goal", "", "v2 campaign goal (default: assess <target>)")
	_ = benchCmd.MarkFlagRequired("corpus")
	rootCmd.AddCommand(benchCmd)
}

// runBenchV2 drives the autonomous engine against each case and prints the
// same per-class verdicts the v1 bench does, plus the campaign's own
// economics: tokens, turns, planner decisions, terminal reason.
func runBenchV2(cmd *cobra.Command, cases []bench.Case) error {
	cfg, err := llm.Resolve()
	if err != nil {
		return err
	}
	cfg.Normalize()
	if !cfg.Enabled {
		return fmt.Errorf("bench --engine v2 needs a model - enable one under Local AI or set ZERQON_LLM_ENABLED=1")
	}
	model, err := llm.New(cfg)
	if err != nil {
		return fmt.Errorf("bench: llm: %w", err)
	}
	if err := model.Health(cmd.Context()); err != nil {
		return fmt.Errorf("bench: llm health: %w", err)
	}

	for _, c := range cases {
		if targetFlag := cmd.Flags().Lookup("target"); targetFlag != nil && targetFlag.Changed && !benchOpts.fixture {
			t, _ := cmd.Flags().GetString("target")
			c.Target = t
		}
		fmt.Printf("bench v2: running campaign %q against %s (planner %s)...\n", c.Name, c.Target, benchOpts.planner)
		rep, rerr := bench.RunCampaignCase(cmd.Context(), c, bench.CampaignOptions{
			Planner: benchOpts.planner,
			Budget:  benchOpts.budget,
			Goal:    benchOpts.goal,
			Timeout: time.Duration(benchOpts.timeout) * time.Second,
		}, model)
		if rerr != nil {
			return rerr
		}
		fmt.Printf("  recall %.0f%%  precision %.0f%%  findings %d  tokens %d  turns %d  intents %d  planner calls %d  (%.1fs)  ended: %s\n",
			rep.Recall*100, rep.Precision*100, rep.Findings, rep.Tokens, rep.Turns, rep.Intents, rep.PlannerCalls, rep.DurationSec, rep.Terminal)
		for _, cls := range rep.Classes {
			status := "ok"
			if len(cls.Missed) > 0 {
				status = fmt.Sprintf("MISSED %d", len(cls.Missed))
			}
			fmt.Printf("    %-22s %d/%d recalled [%s]\n", cls.Class, cls.Recalled, cls.Positive, status)
		}
		for _, fn := range rep.FN {
			fmt.Printf("    FN: class=%q path=%q note=%s\n", fn.Class, fn.Path, fn.Note)
		}
		for _, fp := range rep.FPFindings {
			fmt.Printf("    FP: module=%s kind=%s asset=%s (%s)\n", fp["module"], fp["kind"], fp["asset"], fp["title"])
		}
		for _, n := range rep.Negatives {
			status := "silent (ok)"
			if n.Hit {
				status = fmt.Sprintf("FIRED: %s - %s", n.Module, n.Finding)
			}
			fmt.Printf("    negative %-20s %s\n", n.Path, status)
		}
	}
	return nil
}
