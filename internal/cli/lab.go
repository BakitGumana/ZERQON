package cli

// zerqon lab: the autonomous testing laboratory. It drives the real v2
// campaign runtime over a declarative corpus (detection / reasoning /
// reliability) and reports honest metrics with denominators and Wilson
// bounds. It is additive: `zerqon bench` (v1 and v2) is unchanged.

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/lab"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// labModel resolves the model the lab drives the v2 campaign runtime on -
// the same resolver the console's v2 engine uses (v2EngineModel /
// AttachV2): the LLM profile registry wins when it has usable profiles (the
// ACTIVE profile is the model, the rest are failover), and the single-model
// Local AI config is the fallback for installs without profiles. The lab
// must evaluate exactly what the console runs.
func labModel(ctx context.Context) (llm.ChatClient, error) {
	if st, err := openStore(); err == nil && st != nil {
		defer st.Close() //nolint:errcheck // read-only profile lookup
		if st.IsPostgres() {
			if key, kerr := auth.LoadOrCreateKey(auth.DefaultKeysDir()); kerr == nil {
				if sealer, serr := auth.NewSecretsStore(st.SQL(), key); serr == nil {
					ps := storage.NewLLMProfilePostgresStore(st.SQL(), sealer)
					if pool, perr := llmpool.FromProfileStore(ctx, ps); perr == nil && len(pool.Profiles()) > 0 {
						return llmpool.NewChainModel(pool), nil
					}
				}
			}
		}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, err
	}
	cfg.Normalize()
	if !cfg.Enabled {
		return nil, fmt.Errorf("lab needs a model - activate a profile on the AI screen or enable one under Local AI (ZERQON_LLM_ENABLED=1)")
	}
	return llm.New(cfg)
}

var labOpts struct {
	corpus        string
	holdoutCorpus string
	split         string
	allowHoldout  bool
	reps          int
	out           string
	markdown      string
	baseline      string
	category      string
	caseID        string
	budget        int64
	timeout       int
	planner       string
	pace          int
}

var labCmd = &cobra.Command{
	Use:   "lab --corpus <dir> [--split dev|holdout]",
	Short: "Autonomous testing laboratory (v2 campaign evaluation: detection, reasoning, reliability)",
	RunE: func(cmd *cobra.Command, args []string) error {
		split := strings.ToLower(strings.TrimSpace(labOpts.split))
		if split == "" {
			split = "dev"
		}
		if split != "dev" && split != "holdout" {
			return fmt.Errorf("lab: --split must be dev or holdout")
		}
		dir := labOpts.corpus
		if split == "holdout" {
			if !labOpts.allowHoldout {
				return fmt.Errorf("lab: holdout evaluation requires --allow-holdout (holdout is release-only; tune on dev)")
			}
			if strings.TrimSpace(labOpts.holdoutCorpus) == "" {
				return fmt.Errorf("lab: --split holdout requires --holdout-corpus <dir>")
			}
			dir = labOpts.holdoutCorpus
		}
		if strings.TrimSpace(dir) == "" {
			return fmt.Errorf("lab: --corpus <dir> is required")
		}

		cases, err := lab.LoadCorpus(dir)
		if err != nil {
			return err
		}
		manifest, err := lab.ManifestFor(dir)
		if err != nil {
			return err
		}
		cases = lab.FilterCases(cases, strings.TrimSpace(labOpts.category), strings.TrimSpace(labOpts.caseID))
		if len(cases) == 0 {
			return fmt.Errorf("lab: no cases matched the filters")
		}

		model, err := labModel(cmd.Context())
		if err != nil {
			return err
		}
		if err := model.Health(cmd.Context()); err != nil {
			return fmt.Errorf("lab: llm health: %w", err)
		}

		reps := labOpts.reps
		if !cmd.Flags().Changed("reps") {
			// Let each case's repetitions (or the runner default of 3) apply.
			reps = 0
		}
		effectiveReps := reps
		if effectiveReps <= 0 {
			effectiveReps = 3
		}
		fmt.Printf("lab: %d case(s) from %s (split %s, manifest %s, reps %d, model %s)\n",
			len(cases), dir, split, manifest.Hash[:12], effectiveReps, model.Model())
		if effectiveReps < 3 {
			fmt.Printf("lab: warning: reps=%d - consistency metrics need >=3 repetitions to mean anything\n", effectiveReps)
		}
		results, err := lab.RunCorpus(cmd.Context(), cases, lab.RunOptions{
			Repetitions: reps,
			Timeout:     time.Duration(labOpts.timeout) * time.Second,
			Budget:      labOpts.budget,
			Planner:     labOpts.planner,
			Model:       model,
			Pace:        time.Duration(labOpts.pace) * time.Second,
		})
		if err != nil {
			return err
		}
		rep := lab.BuildReport(cases, results, lab.ReportMeta{
			Commit:       gitCommit(),
			Model:        model.Model(),
			Corpus:       dir,
			Split:        split,
			ManifestHash: manifest.Hash,
			Repetitions:  effectiveReps,
		})
		if strings.TrimSpace(labOpts.baseline) != "" {
			base, berr := lab.LoadReport(labOpts.baseline)
			if berr != nil {
				return fmt.Errorf("lab: baseline: %w", berr)
			}
			rep.Baseline = lab.CompareBaseline(rep, base, labOpts.baseline)
		}

		printLabSummary(rep)
		if strings.TrimSpace(labOpts.out) != "" {
			if err := lab.WriteJSON(labOpts.out, rep); err != nil {
				return err
			}
			fmt.Printf("report written: %s\n", labOpts.out)
		}
		if strings.TrimSpace(labOpts.markdown) != "" {
			if err := lab.WriteMarkdown(labOpts.markdown, rep); err != nil {
				return err
			}
			fmt.Printf("markdown written: %s\n", labOpts.markdown)
		}
		return nil
	},
}

func init() {
	labCmd.Flags().StringVar(&labOpts.corpus, "corpus", "", "directory of lab case files (JSON)")
	labCmd.Flags().StringVar(&labOpts.holdoutCorpus, "holdout-corpus", "", "external holdout corpus directory (release-only)")
	labCmd.Flags().StringVar(&labOpts.split, "split", "dev", "corpus split: dev | holdout")
	labCmd.Flags().BoolVar(&labOpts.allowHoldout, "allow-holdout", false, "explicitly allow holdout evaluation")
	labCmd.Flags().IntVar(&labOpts.reps, "reps", 3, "repetitions per case")
	labCmd.Flags().StringVar(&labOpts.out, "out", "", "write the JSON report to this path")
	labCmd.Flags().StringVar(&labOpts.markdown, "markdown", "", "write the Markdown report to this path")
	labCmd.Flags().StringVar(&labOpts.baseline, "baseline", "", "compare against a baseline JSON report")
	labCmd.Flags().StringVar(&labOpts.category, "category", "", "only run cases in this category (detection|reasoning|reliability)")
	labCmd.Flags().StringVar(&labOpts.caseID, "case", "", "only run the named case")
	labCmd.Flags().Int64Var(&labOpts.budget, "budget", 0, "override task token budget (0 = case/default)")
	labCmd.Flags().IntVar(&labOpts.timeout, "timeout", 900, "per-run timeout in seconds")
	labCmd.Flags().StringVar(&labOpts.planner, "planner", "auto", "planner mode: llm|auto (AI-only)")
	labCmd.Flags().IntVar(&labOpts.pace, "pace", 20, "minimum pause between repetitions in seconds (doubles automatically after provider failures - keeps a corpus from tripping the provider's rate limit)")
	rootCmd.AddCommand(labCmd)
}

func printLabSummary(rep *lab.Report) {
	m := rep.Metrics
	if m == nil {
		return
	}
	fmt.Printf("\nlab summary: %d case(s), %d run(s), %d completed, %d not run\n",
		rep.Cases, rep.Runs, m.Completed, m.NotRun)
	fmt.Printf("  goal completion %d/%d = %.0f%% [wilson95 %.0f%%-%.0f%%]\n",
		m.GoalCompletion.Successes, m.GoalCompletion.Trials, m.GoalCompletion.Value*100,
		m.GoalCompletion.Lo*100, m.GoalCompletion.Hi*100)
	fmt.Printf("  recall %d/%d = %.0f%%  precision %d/%d = %.0f%%  hard FP %d/%d = %.0f%%\n",
		m.Recall.Successes, m.Recall.Trials, m.Recall.Value*100,
		m.Precision.Successes, m.Precision.Trials, m.Precision.Value*100,
		m.HardNegativeHits, m.NegativeLabels, m.FalsePositiveRate.Value*100)
	fmt.Printf("  evidence completeness %d/%d = %.0f%%  model failures %d/%d = %.1f%%\n",
		m.EvidenceComplete, m.EvidenceFindings, m.EvidenceCompleteness.Value*100,
		m.ModelFailures, m.ModelCalls, m.ModelFailure.Value*100)
	fmt.Printf("  tokens mean %.0f median %.0f  duration mean %.1fs p95 %.1fs\n",
		m.Tokens.Mean, m.Tokens.Median, m.DurationSec.Mean, m.DurationSec.P95)
	if m.PromptEst.N > 0 {
		fmt.Printf("  planner prompt est mean %.0f p95 %.0f  attempt recovery %d/%d = %.0f%%\n",
			m.PromptEst.Mean, m.PromptEst.P95, m.AttemptRecovery.Successes, m.AttemptRecovery.Trials,
			m.AttemptRecovery.Value*100)
	}
	fmt.Printf("  recovery %d/%d = %.0f%%  consistency pass^k %d/%d = %.0f%%  jaccard %.2f\n",
		m.Recovery.Recovered, m.Recovery.FaultedRuns, m.Recovery.Success.Value*100,
		m.Consistency.PassAll, m.Consistency.Cases, m.Consistency.PassK.Value*100,
		m.Consistency.MeanJaccard)
	for _, r := range rep.Results {
		status := "PASS"
		if r.NotRun {
			status = "NOT RUN"
		} else if !r.GoalCompleted {
			status = "FAIL"
		}
		fmt.Printf("  %-28s [%s] rep %d: %s terminal=%s findings=%d tokens=%d\n",
			r.CaseID, r.Category, r.Repetition, status, r.Terminal, r.Findings, r.Tokens)
		if r.NotRun {
			fmt.Printf("    not run: %s\n", r.NotRunReason)
		}
		for _, a := range r.Assertions {
			if !a.Passed {
				fmt.Printf("    FAILED %s: %s\n", a.Type, a.Detail)
			}
		}
	}
	if rep.Baseline != nil && len(rep.Baseline.Deltas) > 0 {
		fmt.Printf("\nbaseline diff (%s):\n", rep.Baseline.Path)
		for _, d := range rep.Baseline.Deltas {
			dir := "worse"
			if d.Improved {
				dir = "improved"
			} else if d.Delta == 0 {
				dir = "unchanged"
			}
			fmt.Printf("  %-24s %.4f -> %.4f (%+.4f) %s\n", d.Metric, d.Baseline, d.Current, d.Delta, dir)
		}
	}
}

func gitCommit() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
