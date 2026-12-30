package cli

// zerqon replay: the campaign replay + reasoning debugger. It reconstructs
// one recorded lab run from its report JSON - the planner's decisions, the
// workers' activity, the attempt ledger, the goals and the findings - and
// answers the four "why" questions (objective selection, attempt rejection,
// evidence flips, finish reason). It sends nothing to any target and needs
// no model: pure reconstruction from artifacts the harness already recorded.

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/lab"
)

var replayOpts struct {
	caseID   string
	rep      int
	explain  bool
	tail     int
	decision string
}

var replayCmd = &cobra.Command{
	Use:   "replay <report.json>",
	Short: "Replay and debug a recorded lab run (no target, no model)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		rep, err := lab.LoadReport(args[0])
		if err != nil {
			return err
		}
		if strings.TrimSpace(replayOpts.caseID) == "" {
			return printReplayIndex(rep)
		}
		pick := -1
		for i := range rep.Results {
			r := rep.Results[i]
			if r.CaseID != replayOpts.caseID {
				continue
			}
			if replayOpts.rep > 0 && r.Repetition != replayOpts.rep {
				continue
			}
			pick = i
			break
		}
		if pick < 0 {
			return fmt.Errorf("replay: case %q (rep %d) not found in %s - run without --case to list runs",
				replayOpts.caseID, replayOpts.rep, args[0])
		}
		res := rep.Results[pick]
		if replayOpts.explain {
			fmt.Print(lab.RenderExplain(res))
			return nil
		}
		if strings.TrimSpace(replayOpts.decision) != "" {
			out, found := lab.RenderDecision(res, strings.TrimSpace(replayOpts.decision))
			if !found {
				return fmt.Errorf("replay: decision %q not found in case %s (planner traces only)", replayOpts.decision, res.CaseID)
			}
			fmt.Print(out)
			return nil
		}
		fmt.Print(lab.RenderReplay(lab.BuildTimeline(res), replayOpts.tail))
		return nil
	},
}

// printReplayIndex lists every run in the report: one line each, the shape
// an operator scans before picking a run to replay.
func printReplayIndex(rep *lab.Report) error {
	fmt.Printf("report: %s · model %s · commit %s · %d run(s)\n\n",
		rep.GeneratedAt, rep.Model, rep.Commit, len(rep.Results))
	fmt.Printf("%-32s %-11s %-4s %-6s %-22s %-8s %s\n",
		"CASE", "CATEGORY", "REP", "RESULT", "TERMINAL", "TOKENS", "FINDINGS")
	for _, r := range rep.Results {
		status := "PASS"
		if r.NotRun {
			status = "SKIP"
		} else if !r.GoalCompleted {
			status = "FAIL"
		}
		terminal := r.Terminal
		if core.TerminalReason(r.Terminal) == core.ReasonTimeout {
			terminal += " (clock-kill)"
		}
		fmt.Printf("%-32s %-11s %-4d %-6s %-22s %-8d %d\n",
			r.CaseID, r.Category, r.Repetition, status, terminal, r.Tokens, r.Findings)
	}
	fmt.Printf("\nreplay one run:   zerqon replay %s --case <case-id>\n", args0(rep))
	fmt.Printf("debug one run:    zerqon replay %s --case <case-id> --explain\n", args0(rep))
	return nil
}

func args0(rep *lab.Report) string { return "<report.json>" }

func init() {
	replayCmd.Flags().StringVar(&replayOpts.caseID, "case", "", "case id to replay (omit to list runs)")
	replayCmd.Flags().IntVar(&replayOpts.rep, "rep", 0, "repetition number (default: first match)")
	replayCmd.Flags().BoolVar(&replayOpts.explain, "explain", false, "answer the four why-questions instead of the timeline")
	replayCmd.Flags().IntVar(&replayOpts.tail, "tail", 40, "show only the last N worker events (0 = all)")
	replayCmd.Flags().StringVar(&replayOpts.decision, "decision", "", "render ONE planner decision by trace id (requires --case)")
	rootCmd.AddCommand(replayCmd)
}
