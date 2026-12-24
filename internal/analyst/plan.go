package analyst

// Next-step planner (phase 4). One model call over the scan's verified
// findings + target model; the reply is validated, clamped, and stored in
// the scan metadata. Steps are suggestions for the operator - nothing here
// can run, and the planner never sees or changes scope.

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Plan field limits (chars).
const (
	planMaxSteps    = 6
	planMaxSummary  = 300
	planMaxTitle    = 90
	planMaxWhy      = 220
	planMaxHow      = 220
	planMaxFocus    = 120
	planMaxFindings = 12
)

// PlanSystemPrompt is pinned (core.PlanPromptVersion).
const PlanSystemPrompt = `You are an advisory security planner for ZERQON, a deterministic authorized-scanning tool.
You receive the verified findings of one scan and the scan's target model (stack, auth, noise).
The operator owns this target and has authorized testing.

Suggest the next MANUAL checks a human analyst should run. You cannot execute anything and you
must not assume capabilities the evidence does not support. Stay strictly inside the described
target: never suggest attacking other hosts, users, or services. Prefer checks that confirm or
refute what the scan suspected.

Return exactly one JSON object:
  summary  one sentence, max 300 chars
  steps    up to 6 objects, most important first:
    title     short imperative, max 90 chars (e.g. "Confirm the exposed .env is actually live config")
    why       what the scan saw that makes this worth checking, max 220 chars
    how       a concrete manual check idea (request shape, setting to inspect), max 220 chars
    focus     the asset or area, max 120 chars
    priority  integer 1 (nice to know) .. 5 (do first)

No prose outside the JSON object.`

// rawPlan mirrors the model's reply.
type rawPlan struct {
	Summary string `json:"summary"`
	Steps   []struct {
		Title    string `json:"title"`
		Why      string `json:"why"`
		How      string `json:"how"`
		Focus    string `json:"focus"`
		Priority int    `json:"priority"`
	} `json:"steps"`
}

// Plan generates and stores the advisory next-step plan for a scan.
func (a *Analyzer) Plan(ctx context.Context, scanID string) (*core.NextStepPlan, error) {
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
	profile, _ := a.store.GetProfile(scanID)

	user := planCaseFile(scan.Target, findings, profile)
	var raw rawPlan
	if _, err := a.client.ChatJSON(ctx, PlanSystemPrompt, user, &raw); err != nil {
		return nil, err
	}
	plan, err := normalizePlan(&raw, scanID, a.client.Model())
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := a.store.PutScanPlan(scanID, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// normalizePlan validates and clamps the model reply, fail-closed.
func normalizePlan(raw *rawPlan, scanID, model string) (*core.NextStepPlan, error) {
	summary := strings.TrimSpace(raw.Summary)
	if summary == "" && len(raw.Steps) == 0 {
		return nil, fmt.Errorf("plan reply is empty")
	}
	plan := &core.NextStepPlan{
		ScanID:    scanID,
		Model:     model,
		PromptVer: core.PlanPromptVersion,
		Summary:   truncate(summary, planMaxSummary),
	}
	for _, s := range raw.Steps {
		if len(plan.Steps) >= planMaxSteps {
			break
		}
		title := strings.TrimSpace(s.Title)
		if title == "" {
			continue // a step without a title is not a step
		}
		priority := s.Priority
		if priority < 1 {
			priority = 1
		}
		if priority > 5 {
			priority = 5
		}
		plan.Steps = append(plan.Steps, core.PlanStep{
			Title:    truncate(title, planMaxTitle),
			Why:      truncate(strings.TrimSpace(s.Why), planMaxWhy),
			How:      truncate(strings.TrimSpace(s.How), planMaxHow),
			Focus:    truncate(strings.TrimSpace(s.Focus), planMaxFocus),
			Priority: priority,
		})
	}
	if len(plan.Steps) == 0 && summary == "" {
		return nil, fmt.Errorf("plan reply had no usable steps")
	}
	return plan, nil
}

// planCaseFile renders the compact planner input: findings summary + stack/auth context.
func planCaseFile(target string, findings []storage.Finding, profile *core.TargetModel) string {
	var b strings.Builder
	b.WriteString(`{"target":`)
	b.WriteString(jstr(truncate(target, 200)))
	b.WriteString(`,"findings":[`)
	n := 0
	for _, f := range findings {
		if n >= planMaxFindings {
			break
		}
		// chains are narratives, not probes; the planner still sees them
		if n > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"title":%s,"severity":%s,"verdict":%s,"confidence":%.2f,"asset":%s,"module":%s}`,
			jstr(truncate(f.Title, 120)), jstr(string(f.Severity)), jstr(string(f.Verdict)),
			f.Confidence, jstr(truncate(f.Asset, 150)), jstr(f.Module))
		n++
	}
	b.WriteString(`]`)

	if profile != nil {
		var tech []string
		for i, t := range profile.Tech {
			if i >= 8 {
				break
			}
			name := t.Name
			if t.Version != "" {
				name += " " + t.Version
			}
			tech = append(tech, name)
		}
		if len(tech) > 0 {
			b.WriteString(`,"tech":`)
			b.WriteString(jstr(strings.Join(tech, ", ")))
		}
		if len(profile.Params) > 0 {
			fmt.Fprintf(&b, `,"parameters_classified":%d`, len(profile.Params))
		}
		b.WriteString(`,"auth":{"login":`)
		fmt.Fprintf(&b, `%t,"session_verified":%t,"logged_in":%t}`,
			profile.Auth.HasLogin, profile.Auth.AuthTested, profile.Auth.LoggedIn)
	}
	b.WriteString(`}`)
	return b.String()
}
