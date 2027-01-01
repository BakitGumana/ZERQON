package analyst

// The AI report narrative (phase: report generator). One model call over
// the scan's case file - the same findings table the autonomous engine,
// the chat drafts and the v1 modules all write into - producing the
// connective prose a report renders around its evidence: an executive
// summary, key observations, recommended actions and the risk story.
//
// The same honesty rules as every analysis pass apply: the narrative is a
// labelled second opinion, never a verdict; it is validated and clamped
// fail-closed before it is stored; and without a configured model the
// report renders unchanged (the deterministic evidence carries it).

import (
	"context"
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// Narrative field limits (chars).
const (
	narrativeMaxSummary  = 900
	narrativeMaxStory    = 900
	narrativeMaxPoints   = 6
	narrativeMaxTitle    = 120
	narrativeMaxDetail   = 400
	narrativeMaxActions  = 6
	narrativeMaxAction   = 220
	narrativeMaxFindings = 20
)

// NarrativeSystemPrompt is pinned (core.NarrativePromptVersion).
const NarrativeSystemPrompt = `You are an advisory report writer for ZERQON, a deterministic authorized-scanning tool.
You receive the VERIFIED findings of one scan (from its modules, its autonomous engine and the operator's chat session), severity counts, and the recon asset map. The operator owns this target and has authorized testing.

Write the narrative a security report needs around that evidence. Rules:
- The evidence is the truth; you CONNECT it, you never invent findings, severities or capabilities the rows do not support.
- Findings marked "suspected" stay suspected in your prose; never upgrade them to confirmed.
- If the case file has a CAMPAIGN GOAL, the narrative MUST answer that goal directly, not just describe findings by severity:
  * State the highest tier/level the goal defines that was reached with VERIFIED evidence, or if none was verified, the tier you stopped at and why.
  * Use the TODOLIST and PLANNER FINAL REPORT as the campaign's recorded plan and closing statement, but the findings/evidence remain the truth: never upgrade a tier, verdict or capability beyond what the rows support.
  * For every open/unreached tier or goal, say it is unreached or unverified and name its blocker (or say no blocker was recorded / it was not tested).
  * Absence of severity findings is NOT completion of the goal: a low-risk result that never tested a tier stopped at that tier.
  * Label each tier/claim verified or inferred as the evidence supports (verified = captured request+response).
  * Never hand verification back to the operator ("merits verification", "warrants review"); state what the evidence establishes and what remains untested.
- Stay strictly inside the described target. Never name other hosts, users or services.
- A reader is a technical stakeholder: concrete, no filler, no scare language.

Return exactly one JSON object:
  executive_summary    2-4 sentences, the state of the target's exposure, max 900 chars
  key_observations     up to 6 objects, most important first:
    title  short, max 120 chars
    detail what the evidence shows and why it matters, max 400 chars
  recommended_actions  up to 6 concrete next steps, max 220 chars each
  risk_story           one short paragraph tying the findings into overall risk, max 900 chars

No prose outside the JSON object.`

// rawNarrative mirrors the model's reply.
type rawNarrative struct {
	ExecutiveSummary string `json:"executive_summary"`
	KeyObservations  []struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
	} `json:"key_observations"`
	RecommendedActions []string `json:"recommended_actions"`
	RiskStory          string   `json:"risk_story"`
}

// Narrative generates and stores the advisory report narrative for a scan.
func (a *Analyzer) Narrative(ctx context.Context, scanID string) (*core.AINarrative, error) {
	scan, err := a.store.GetScan(scanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("analyst: scan %s not found", scanID)
	}
	findings, err := a.store.ListFindings(scanID)
	if err != nil {
		return nil, fmt.Errorf("analyst: list findings: %w", err)
	}
	// The case file covers BOTH sources: the classic table's rows (v1
	// modules + chat drafts) and, when the v2 evidence store is wired, the
	// campaign's verified findings for the same task id.
	if a.Evidence != nil {
		if merged, merr := evidence.MergeIntoFindings(ctx, findings, a.Evidence, scanID, 500); merr == nil {
			findings = merged
		}
	}
	// Counts and risk are recomputed from the MERGED rows: the store's
	// CountFindings reads the classic table only, so a v2 campaign whose
	// findings live in the evidence store would otherwise tell the model
	// "0 findings" while the case file lists them. Same shape CountFindings
	// returns (severity + verdict:*) so RiskScore splits full/half weight.
	counts := map[string]int{}
	for _, f := range findings {
		counts[string(f.Severity)]++
		counts["verdict:"+string(f.Verdict)]++
	}

	campaign := a.narrativeCampaign(ctx, scanID)
	user := narrativeCaseFile(scan, findings, counts, campaign)
	var raw rawNarrative
	if _, err := a.client.ChatJSON(ctx, NarrativeSystemPrompt, user, &raw); err != nil {
		return nil, err
	}
	narr, err := normalizeNarrative(&raw, scanID, a.client.Model())
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := a.store.PutScanNarrative(scanID, narr); err != nil {
		return nil, err
	}
	return narr, nil
}

// narrativeCampaign is the v2 campaign context the narrative needs to
// answer the operator's goal: what was asked, what happened to the plan,
// and the planner's own closing statement.
type narrativeCampaign struct {
	Goal        string
	Status      string
	Terminal    string
	Goals       []core.Goal
	FinalReport string
}

// narrativeCampaign reads the task goal, todolist and planner finish report
// (nil-safe when no v2 graph is wired, or for v1-only scans).
func (a *Analyzer) narrativeCampaign(ctx context.Context, taskID string) narrativeCampaign {
	var c narrativeCampaign
	if a.Graph == nil {
		return c
	}
	if t, err := a.Graph.Task(ctx, taskID); err == nil && t != nil {
		c.Goal = strings.TrimSpace(t.Goal)
		c.Status = string(t.Status)
		c.Terminal = string(t.TerminalReason)
	}
	if gs, err := a.Graph.Goals(ctx, taskID); err == nil {
		c.Goals = gs
	}
	if st := a.Graph.Store(); st != nil {
		if evs, err := st.ListEvents(ctx, taskID, 100); err == nil {
			// Newest matching report wins regardless of store ordering.
			for _, ev := range evs {
				if ev.Kind != "planner_finish_report" {
					continue
				}
				if v, ok := ev.Payload["report"]; ok {
					if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
						c.FinalReport = s
					}
				}
			}
		}
	}
	return c
}

// narrativeCaseFile renders the model's input: one line per finding
// (capped), the counts, and the scan's shape. Every row is already the
// detection engine's honest verdict - the model connects, never judges.
func narrativeCaseFile(scan *storage.ScanRow, findings []storage.Finding, counts map[string]int, campaign narrativeCampaign) string {
	var b strings.Builder
	if campaign.Goal != "" {
		fmt.Fprintf(&b, "CAMPAIGN GOAL (the operator's contract - the narrative must answer this directly):\n%s\n", campaign.Goal)
		if campaign.Status != "" || campaign.Terminal != "" {
			fmt.Fprintf(&b, "CAMPAIGN STATUS: status=%s terminal_reason=%s\n", campaign.Status, campaign.Terminal)
		}
		if len(campaign.Goals) > 0 {
			b.WriteString("TODOLIST (the campaign's recorded plan goals and statuses):\n")
			for i, g := range campaign.Goals {
				if i >= 16 {
					fmt.Fprintf(&b, "  ... and %d more goals\n", len(campaign.Goals)-i)
					break
				}
				fmt.Fprintf(&b, "  [%s] %s", g.Status, clamp(g.Title, 140))
				if strings.TrimSpace(g.DoneWhen) != "" {
					fmt.Fprintf(&b, " (done when: %s)", clamp(g.DoneWhen, 200))
				}
				b.WriteString("\n")
			}
		}
		if campaign.FinalReport != "" {
			b.WriteString("PLANNER FINAL REPORT (the campaign's own closing statement; use it to answer the goal):\n")
			b.WriteString(clamp(campaign.FinalReport, 1200) + "\n")
		}
		b.WriteString("\n")
	}
	scanned := "unknown"
	if scan.StartedAt != nil {
		scanned = scan.StartedAt.Format("2006-01-02 15:04")
	}
	fmt.Fprintf(&b, "TARGET: %s\nSCANNED: %s\nENGINE RISK SCORE: %d\nFINDINGS: %d (critical %d, high %d, medium %d, low %d, info %d)\n\n",
		scan.Target, scanned, storage.RiskScore(counts),
		len(findings), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
	n := 0
	for _, f := range findings {
		if n >= narrativeMaxFindings {
			fmt.Fprintf(&b, "... and %d more findings (summarize the pattern, not each one)\n", len(findings)-n)
			break
		}
		fmt.Fprintf(&b, "- [%s][%s] %s | asset: %s | module: %s | confidence: %.2f\n",
			f.Severity, f.Verdict, f.Title, f.Asset, f.Module, f.Confidence)
		if strings.TrimSpace(f.Description) != "" {
			fmt.Fprintf(&b, "  %s\n", narrativeFirstSentence(f.Description))
		}
		n++
	}
	if len(findings) == 0 {
		b.WriteString("(no findings recorded - the scan completed clean; say so honestly)\n")
	}
	return b.String()
}

// narrativeFirstSentence trims a finding's description to its opening
// sentence (the case file stays one line per finding).
func narrativeFirstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

// normalizeNarrative validates and clamps the model reply, fail-closed.
func normalizeNarrative(raw *rawNarrative, scanID, model string) (*core.AINarrative, error) {
	summary := strings.TrimSpace(raw.ExecutiveSummary)
	if summary == "" && len(raw.KeyObservations) == 0 {
		return nil, fmt.Errorf("narrative reply is empty")
	}
	narr := &core.AINarrative{
		ScanID:           scanID,
		ExecutiveSummary: clamp(summary, narrativeMaxSummary),
		RiskStory:        clamp(raw.RiskStory, narrativeMaxStory),
		Model:            model,
		PromptVersion:    core.NarrativePromptVersion,
	}
	for _, o := range raw.KeyObservations {
		if len(narr.KeyObservations) >= narrativeMaxPoints {
			break
		}
		title := strings.TrimSpace(o.Title)
		if title == "" {
			continue
		}
		narr.KeyObservations = append(narr.KeyObservations, core.NarrativePoint{
			Title:  clamp(title, narrativeMaxTitle),
			Detail: clamp(o.Detail, narrativeMaxDetail),
		})
	}
	for _, act := range raw.RecommendedActions {
		if len(narr.RecommendedActions) >= narrativeMaxActions {
			break
		}
		if s := strings.TrimSpace(act); s != "" {
			narr.RecommendedActions = append(narr.RecommendedActions, clamp(s, narrativeMaxAction))
		}
	}
	return narr, nil
}

// clamp truncates on rune boundaries (the plan normalizer's discipline).
func clamp(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return strings.TrimSpace(string(r[:max])) + "…"
}
