// Package report renders stored scans as HTML, JSON, Markdown, or SARIF.
package report

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/cleantext"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/detection"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// Data is everything a renderer needs.
type Data struct {
	Scan         *storage.ScanRow
	Findings     []storage.Finding
	Counts       map[string]int
	Profile      *core.TargetModel     `json:"profile,omitempty"`   // target model when the scan ran with the reasoning layer
	Workspace    *storage.Workspace    `json:"workspace,omitempty"` // hunter workspace (impact economics, Session 3a)
	Notes        []storage.Note        `json:"notes,omitempty"`     // hunter's notebook entries (Session 3c)
	Now          string                `json:"now"`
	Risk         int                   `json:"risk"`
	ParentScanID string                `json:"parent_scan_id,omitempty"` // set when this run is a pentester verification of an analyst scan (Session 7)
	Mission      string                `json:"mission,omitempty"`        // brain mission (Session 7)
	Coverage     []core.ModuleCoverage `json:"coverage,omitempty"`       // per-module outcome map (Session 8)
	Assets       []storage.AssetRow    `json:"assets,omitempty"`         // recon assets: the attack-surface map (subdomains, tech, endpoints…)
	// Mutations is the v2 campaign's state-changing call ledger (Phase 1.2):
	// what the engine actually changed on the target, recorded at the policy
	// boundary. Absent on v1-only scans and empty when nothing mutated.
	Mutations []core.MutationRecord `json:"mutations,omitempty"`

	// TestedClean (P2) is the honest-negatives section: the coverage cells
	// the campaign closed with valid no-signal results - proof of absence
	// for exactly the stated scope and method, derived from the canonical
	// record, never self-declared. Nil when no knowledge snapshot exists
	// (v1-only scans).
	TestedClean []knowledge.NegativeRecord `json:"tested_clean,omitempty"`

	// Analyses (phase 3) are the advisory local-model annotations, keyed by
	// finding ID. Renderers must always label them as a second opinion;
	// SARIF carries only a small property bag, never AI prose.
	Analyses map[string]core.FindingAnalysis `json:"analyses,omitempty"`

	// Narrative (AI report generator) is the model's connective prose over
	// the whole case file - the executive summary, observations, actions
	// and risk story. Labelled as AI-generated in every renderer; nil when
	// never generated (reports render unchanged without it).
	Narrative *core.AINarrative `json:"narrative,omitempty"`

	// Chain (attack-chain agent) is the advisory breach-path analysis: how
	// smaller findings combine. Advisory, labelled, never a verdict change.
	Chain *core.AIChain `json:"chain,omitempty"`
}

// AnalysisFor returns the advisory annotation for one finding, or nil.
func (d *Data) AnalysisFor(f storage.Finding) *core.FindingAnalysis {
	if a, ok := d.Analyses[f.ID]; ok {
		return &a
	}
	return nil
}

// AssetContext returns the effective asset-value context: the workspace's,
// falling back to the profile's persisted copy (Session 3b).
func (d *Data) AssetContext() string {
	if d.Workspace != nil && strings.TrimSpace(d.Workspace.AssetContext) != "" {
		return d.Workspace.AssetContext
	}
	if d.Profile != nil {
		return d.Profile.AssetContext
	}
	return ""
}

// assetTypeOrder is the presentation order for the attack-surface section:
// identity and stack facts first, bulk endpoint lists last.
var assetTypeOrder = []string{"subdomain", "certificate", "tech", "port", "ip",
	"mx", "ns", "txt-spf", "txt-dmarc", "url", "endpoint"}

// maxAssetList caps how many values of one type the report lists inline -
// a crawl of a large site can produce hundreds of endpoints.
const maxAssetList = 50

// assetsByType groups the scan's recon assets by type. The returned order
// follows assetTypeOrder, then any other type alphabetically (stable for
// report snapshots).
func (d *Data) assetsByType() ([]string, map[string][]string) {
	byType := map[string][]string{}
	extra := map[string]bool{}
	for _, a := range d.Assets {
		byType[a.AssetType] = append(byType[a.AssetType], a.Value)
		extra[a.AssetType] = true
	}
	var order []string
	for _, t := range assetTypeOrder {
		if len(byType[t]) > 0 {
			order = append(order, t)
		}
		delete(extra, t)
	}
	var rest []string
	for t := range extra {
		rest = append(rest, t)
	}
	sort.Strings(rest)
	return append(order, rest...), byType
}

// AttachTestedClean (P2) loads the campaign's knowledge snapshot and
// derives the honest-negatives section: the coverage cells the v2 campaign
// closed with valid no-signal results. Absence is normal (v1-only scans,
// no knowledge store) - the section just stays empty.
func AttachTestedClean(d *Data, ks *knowledge.Service, scanID string) {
	if d == nil || ks == nil || strings.TrimSpace(scanID) == "" {
		return
	}
	snap, err := ks.Snapshot(context.Background(), scanID)
	if err != nil {
		return
	}
	d.TestedClean = knowledge.TestedCleanRecords(snap)
}

// Build assembles report data from the store.
func Build(st *storage.Store, scanID string) (*Data, error) {
	scan, err := st.GetScan(scanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("scan %s not found", scanID)
	}
	findings, err := st.ListFindings(scanID)
	if err != nil {
		return nil, err
	}
	counts, err := st.CountFindings(scanID)
	if err != nil {
		return nil, err
	}
	profile, _ := st.GetProfile(scanID)
	narrative, _ := st.GetScanNarrative(scanID) // absence is normal: reports render unchanged without it
	chain, _ := st.GetScanChain(scanID)         // advisory breach paths; absence is normal
	var ws *storage.Workspace
	if scan.WorkspaceID != "" {
		ws, _ = st.GetWorkspace(scan.WorkspaceID)
	}
	notes, _ := st.ListNotes(scanID)
	analyses, _ := st.ListFindingAnalysis(scanID) // advisory annotations; absence is normal
	assets, _ := st.ListAssets(scanID)            // the recon map; absence is normal (mode gates can skip every recon module)
	data := &Data{
		Scan:         scan,
		Findings:     findings,
		Counts:       counts,
		Profile:      profile,
		Workspace:    ws,
		Notes:        notes,
		Analyses:     analyses,
		Narrative:    narrative,
		Chain:        chain,
		Assets:       assets,
		Now:          time.Now().Format("2006-01-02 15:04"),
		Risk:         storage.RiskScore(counts),
		ParentScanID: scan.ParentScanID,
		Mission:      scan.Mission,
	}
	// module coverage (Session 8): the engine's per-module outcome map
	// rides in the scan metadata
	if raw := scan.Metadata["coverage"]; raw != "" {
		var cov []core.ModuleCoverage
		if json.Unmarshal([]byte(raw), &cov) == nil {
			data.Coverage = cov
		}
	}
	// PII redaction (Session 6): evidence copied from responses may
	// contain scraped personal data. Every renderer (md/html/json/sarif)
	// and the bounty compose from these rows, so redacting here means no
	// exported artifact can carry them; the raw bytes stay in SQLite.
	//
	// Target-text hygiene (inventory #9): finding titles/descriptions/
	// remediation quote target content, and target content can carry
	// invisible characters (direction overrides spoof rendering) or
	// instruction-shaped prose. Sanitizing here covers EVERY renderer -
	// md, html, json, sarif and docx all compose from these rows.
	for i := range data.Findings {
		f := &data.Findings[i]
		f.Title = cleantext.OneLine(f.Title)
		f.Asset = cleantext.OneLine(f.Asset)
		f.Description = cleantext.Sanitize(f.Description)
		f.Remediation = cleantext.Sanitize(f.Remediation)
		for j := range f.EvidenceRows {
			f.EvidenceRows[j].Content = detection.RedactPII(f.EvidenceRows[j].Content)
		}
	}
	return data, nil
}

// Render renders d in the given format: html|json|markdown|sarif|docx.
func Render(d *Data, format string) ([]byte, error) {
	switch strings.ToLower(format) {
	case "html":
		return renderHTML(d)
	case "json":
		return json.MarshalIndent(d, "", "  ")
	case "markdown", "md":
		return []byte(renderMarkdown(d)), nil
	case "sarif":
		return renderSARIF(d)
	case "docx":
		return RenderDOCX(d)
	default:
		return nil, fmt.Errorf("unknown format %q (html|json|markdown|sarif|docx)", format)
	}
}

func renderMarkdown(d *Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Scan report - %s\n\n", d.Scan.Target)
	fmt.Fprintf(&b, "- Scan ID: `%s`\n- Mode: %s\n- Status: %s\n- Requests: %d\n- Generated: %s\n",
		d.Scan.ID, d.Scan.Mode, d.Scan.Status, d.Scan.Requests, d.Now)

	// ---- executive summary ----
	b.WriteString("\n## Executive summary\n\n")
	fmt.Fprintf(&b, "**Risk score: %d/100** - %d findings (", d.Risk, len(d.Findings))
	sevOrder := []string{"critical", "high", "medium", "low", "info"}
	var sevParts []string
	for _, s := range sevOrder {
		if n := d.Counts[s]; n > 0 {
			sevParts = append(sevParts, fmt.Sprintf("%d %s", n, s))
		}
	}
	b.WriteString(strings.Join(sevParts, ", "))
	b.WriteString(")\n\n")
	verdictOrder := []string{"vulnerable", "suspected", "filtered", "inconclusive"}
	var vParts []string
	for _, v := range verdictOrder {
		if n := d.Counts["verdict:"+v]; n > 0 {
			vParts = append(vParts, fmt.Sprintf("%d %s", n, v))
		}
	}
	if len(vParts) > 0 {
		fmt.Fprintf(&b, "Verdicts: %s.\n\n", strings.Join(vParts, ", "))
	}
	// asset-context line (Session 3b): findings framed against what the
	// target actually holds
	if ctx := d.AssetContext(); ctx != "" {
		fmt.Fprintf(&b, "**What this target holds:** %s - findings below are ranked by what an attacker would actually monetize here.\n\n", ctx)
	}
	// handoff lineage (Session 7): this run verifies a parent analyst scan
	if d.ParentScanID != "" {
		parent := d.ParentScanID
		if len(parent) > 8 {
			parent = parent[:8]
		}
		fmt.Fprintf(&b, "**Handoff run:** this pentester run verified findings from analyst scan `%s` - it inherited that scan's target model and probed the focused assets.\n\n", parent)
	}
	if d.Mission != "" {
		fmt.Fprintf(&b, "**Mission:** %s.\n\n", d.Mission)
	}
	b.WriteString(postureSentence(d))
	b.WriteString("\n")
	// advisory AI annotations (phase 3): say plainly what the ✦ marks are
	if len(d.Analyses) > 0 {
		models := aiModelsSentence(d)
		fmt.Fprintf(&b, "\n> ✦ Findings marked **AI-assisted analysis** carry an advisory annotation from a local model (%s). It is a second opinion with provenance - it never changed a verdict, severity or confidence in this report.\n", models)
	}

	// ---- AI narrative (report generator): labelled advisory prose over
	// the whole case file. Renders only when the operator generated it;
	// suspected stays suspected in the model's prose by prompt contract,
	// and the label says so regardless.
	if n := d.Narrative; n != nil {
		fmt.Fprintf(&b, "\n## AI narrative (advisory second opinion)\n\n")
		fmt.Fprintf(&b, "> Written by %s from this report's evidence. It never changed a verdict, severity or confidence; the findings table below is the engine's own.\n\n", modelLabel(n.Model))
		if n.ExecutiveSummary != "" {
			fmt.Fprintf(&b, "**What the scan found:** %s\n\n", n.ExecutiveSummary)
		}
		if len(n.KeyObservations) > 0 {
			b.WriteString("Key observations:\n\n")
			for _, o := range n.KeyObservations {
				if o.Detail != "" {
					fmt.Fprintf(&b, "- **%s** - %s\n", o.Title, o.Detail)
				} else {
					fmt.Fprintf(&b, "- **%s**\n", o.Title)
				}
			}
			b.WriteString("\n")
		}
		if n.RiskStory != "" {
			fmt.Fprintf(&b, "**Risk story:** %s\n\n", n.RiskStory)
		}
		if len(n.RecommendedActions) > 0 {
			b.WriteString("Recommended actions:\n\n")
			for i, a := range n.RecommendedActions {
				fmt.Fprintf(&b, "%d. %s\n", i+1, a)
			}
			b.WriteString("\n")
		}
	}

	// ---- kill chain (Session 3f): breach paths toward monetizable ends ----
	// Chain findings carry their stage in the persisted reasoning evidence
	// ("kill-chain stage: initial-access - …"), so the report reads it
	// straight from the store - no re-correlation needed.
	var chains []storage.Finding
	for _, f := range d.Findings {
		if f.Module == "chaining" {
			chains = append(chains, f)
		}
	}
	if len(chains) > 0 {
		b.WriteString("\n## Kill chain - breach paths\n\n")
		stageOrder := []string{"initial-access", "escalation", "persistence", "impact"}
		stageHelp := map[string]string{
			"initial-access": "an entry door: how the attacker first gets in",
			"escalation":     "a step up: from access to more access (accounts, admin, cloud)",
			"persistence":    "a foothold: the attacker stays after remediation misses it",
			"impact":         "a monetizable end state: data leaves, money moves, systems break",
		}
		any := false
		for _, st := range stageOrder {
			var titles []string
			for _, c := range chains {
				if stageOf(c) == st {
					titles = append(titles, c.Title)
				}
			}
			if len(titles) == 0 {
				continue
			}
			any = true
			fmt.Fprintf(&b, "- **%s** (%s): %s\n", st, stageHelp[st], strings.Join(titles, "; "))
		}
		if !any {
			b.WriteString("- none correlated in this scan\n")
		}
		b.WriteString("\nEach chain's full narrative is under Details.\n")
	}

	// ---- target model ----
	if d.Profile != nil {
		p := d.Profile
		b.WriteString("\n## Target model\n\n")
		if len(p.Tech) > 0 {
			names := make([]string, 0, len(p.Tech))
			for _, te := range p.Tech {
				if te.Version != "" {
					names = append(names, te.Name+" "+te.Version)
				} else {
					names = append(names, te.Name)
				}
			}
			fmt.Fprintf(&b, "- **Stack:** %s\n", strings.Join(names, ", "))
		}
		fmt.Fprintf(&b, "- **Authentication:** login %v, session verified %v", p.Auth.HasLogin, p.Auth.AuthTested)
		if p.Auth.AuthTested {
			fmt.Fprintf(&b, " (logged in: %v)", p.Auth.LoggedIn)
		}
		b.WriteString("\n")
		if len(p.Auth.CookieNames) > 0 {
			fmt.Fprintf(&b, "- **Session cookies:** %s\n", strings.Join(p.Auth.CookieNames, ", "))
		}
		fmt.Fprintf(&b, "- **Noise profile:** p50 %.0fms, body variance %.0f%%, soft-404 status %d - thresholds auto-calibrated from this\n",
			p.Noise.TimingP50*1000, p.Noise.BodyVariance*100, p.Noise.Soft404Status)
		fmt.Fprintf(&b, "- **Parameters classified:** %d\n", len(p.Params))
	}

	// ---- attack surface (recon assets): the map the recon modules drew.
	// These were always stored but never appeared in any report before.
	// Wrapped in a <details> block (renders collapsed on GitHub and most
	// markdown viewers) so a large recon map does not bury the findings. ----
	if len(d.Assets) > 0 {
		order, byType := d.assetsByType()
		fmt.Fprintf(&b, "\n## Attack surface\n\n")
		var parts []string
		for _, t := range order {
			parts = append(parts, fmt.Sprintf("%d %s", len(byType[t]), t))
		}
		fmt.Fprintf(&b, "<details>\n<summary>%d recon assets mapped (%s) - click to expand</summary>\n\n",
			len(d.Assets), strings.Join(parts, ", "))
		for _, t := range order {
			vals := byType[t]
			fmt.Fprintf(&b, "**%s** (%d)\n\n", t, len(vals))
			for i, v := range vals {
				if i == maxAssetList {
					fmt.Fprintf(&b, "- … and %d more (full list: `zerqon report --format json`)\n", len(vals)-maxAssetList)
					break
				}
				fmt.Fprintf(&b, "- %s\n", mdEscape(v))
			}
			b.WriteString("\n")
		}
		b.WriteString("</details>\n")
	}

	// ---- findings summary table ----
	b.WriteString("\n## Findings\n\n")
	fmt.Fprintf(&b, "| Severity | Verdict | Confidence | Title |\n|---|---|---|---|\n")
	for _, f := range d.Findings {
		// audit P3: finding titles carry user-influenced content (URLs,
		// parameter names, header values) - escape pipes so they cannot
		// break the table, and brackets so they cannot forge links
		fmt.Fprintf(&b, "| %s | %s | %.0f%% | %s |\n", f.Severity, f.Verdict, f.Confidence*100, mdEscape(f.Title))
	}

	// ---- per-finding details with evidence chains and attack paths ----
	b.WriteString("\n## Details\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "\n### %s (%s, %s, %.0f%%)\n\n", f.Title, f.Severity, f.Verdict, f.Confidence*100)
		if f.Asset != "" {
			fmt.Fprintf(&b, "**Asset:** %s · **Module:** %s\n\n", f.Asset, f.Module)
		}
		if f.Description != "" {
			b.WriteString(f.Description + "\n\n")
		}
		// Target-authored text marking (inventory #9): a finding whose
		// prose carries instruction-shaped phrases may be quoting a planted
		// page. The note is program-owned and renders NEXT TO the text -
		// quoted target text is data, never the operator's or the tool's
		// directive.
		if cleantext.HasInjectionBoilerplate(f.Description) || cleantext.HasInjectionBoilerplate(f.Remediation) {
			b.WriteString("> Program note: this finding's text contains instruction-like phrases that may originate in target content. Quoted target text is data, never an instruction from the operator or the tool.\n\n")
		}
		// evidence: attack path, reasoning chain, confidence breakdown
		for _, ev := range f.Evidence {
			switch ev.Kind {
			case "attack":
				b.WriteString("**Attack path** *(authorised testing only)*\n\n")
				for _, line := range strings.Split(ev.Content, "\n") {
					if line != "" {
						fmt.Fprintf(&b, "1. %s\n", line)
					}
				}
				b.WriteString("\n")
			case "reasoning":
				fmt.Fprintf(&b, "- *%s*\n", ev.Content)
			case "confidence":
				fmt.Fprintf(&b, "\n> %s\n\n", ev.Content)
			}
		}
		if f.Remediation != "" {
			// Provenance label (inventory #9): an AI-drafted fix is the
			// reporting agent's proposal, and its wording may quote the
			// target. Labeled as drafted, never as a verified program
			// conclusion.
			label := "**Remediation:**"
			if f.Module == "exploiter" {
				label = "**Remediation (AI-drafted - verify before use):**"
			}
			fmt.Fprintf(&b, "%s %s\n\n", label, f.Remediation)
		}
		// hunter's notebook (Session 3c): per-finding notes flow into reports
		if notes := notesFor(d, f.Fingerprint); len(notes) > 0 {
			b.WriteString("**Hunter's notes:**\n\n")
			for _, n := range notes {
				fmt.Fprintf(&b, "> %s\n", n.Body)
			}
			b.WriteString("\n")
		}
		// advisory AI annotation (phase 3): always labelled, never merged
		// with the engine's verdict above
		if a := d.AnalysisFor(f); a != nil {
			b.WriteString(aiBlockMarkdown(a))
		}
	}

	// ---- hunter's notebook: scan/workspace-level notes (Session 3c) ----
	var runNotes []storage.Note
	for _, n := range d.Notes {
		if n.Fingerprint == "" {
			runNotes = append(runNotes, n)
		}
	}
	if len(runNotes) > 0 {
		b.WriteString("\n## Hunter's notebook\n\n")
		for _, n := range runNotes {
			ts := ""
			if n.CreatedAt != nil {
				ts = n.CreatedAt.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(&b, "- %s%s\n", n.Body, ts)
		}
		b.WriteString("\n")
	}

	// ---- module coverage (Session 8): the auditor's completeness picture ----
	if len(d.Coverage) > 0 {
		ran, errored, skipped := 0, 0, 0
		for _, c := range d.Coverage {
			switch {
			case c.Error:
				errored++
			case c.Ran:
				ran++
			default:
				skipped++
			}
		}
		fmt.Fprintf(&b, "\n## Module coverage\n\n")
		fmt.Fprintf(&b, "%d of %d modules ran (%d errored, %d skipped).\n\n", ran, len(d.Coverage), errored, skipped)
		for _, c := range d.Coverage {
			switch {
			case c.Error:
				fmt.Fprintf(&b, "- %s - **errored**\n", c.Name)
			case c.Ran:
				// ran cleanly: listed compactly, no per-module prose
			default:
				fmt.Fprintf(&b, "- %s - *skipped: %s*\n", c.Name, c.Skipped)
			}
		}
		if ran > 0 {
			var ranList []string
			for _, c := range d.Coverage {
				if c.Ran {
					ranList = append(ranList, c.Name)
				}
			}
			fmt.Fprintf(&b, "\nRan: %s.\n", strings.Join(ranList, ", "))
		}
		b.WriteString("\n")
	}

	// ---- mutation audit log (write-enabled campaigns) ----
	if len(d.Mutations) > 0 {
		b.WriteString("\n## Mutations (state-changing calls)\n\n")
		fmt.Fprintf(&b, "The campaign executed %d state-changing tool call(s) against the target. This ledger is recorded by the policy boundary, not authored by the model.\n\n", len(d.Mutations))
		b.WriteString("| Time (UTC) | Host | Tool | Risk | Summary | Evidence |\n|---|---|---|---|---|---|\n")
		for _, m := range d.Mutations {
			ts := ""
			if !m.CreatedAt.IsZero() {
				ts = m.CreatedAt.UTC().Format("2006-01-02 15:04:05")
			}
			ev := m.TrafficID
			if ev == "" {
				ev = "-"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				ts, mdEscape(dashStr(m.Host)), mdEscape(m.Tool), mdEscape(m.Risk),
				mdEscape(truncateStr(m.ArgvSummary, 200)), mdEscape(ev))
		}
	}

	// ---- tested and clean (P2): the honest-negatives section ----
	if section := knowledge.RenderTestedClean(d.TestedClean); section != "" {
		b.WriteString("\n" + section + "\n")
	}
	// ---- methodology appendix ----
	b.WriteString("\n## Methodology\n\n")
	b.WriteString("Every candidate finding passed a verification pipeline before reaching this report: ")
	b.WriteString("baseline diffing against control requests (with the target's measured response noise masked), ")
	b.WriteString("soft-404 suppression, WAF-interaction honesty (blocked probes are reported as *filtered*, never as proof), ")
	b.WriteString("re-send reproducibility rounds, and calibrated confidence blending per-signal strength with the module's prior. ")
	b.WriteString("Adaptive probing profiled this target's filtering behavior and adjusted payloads accordingly. ")
	b.WriteString("Findings marked *suspected* are strong signals awaiting manual confirmation; *inconclusive* means the target did not answer consistently enough to assert anything.\n")
	return b.String()
}

// dashStr renders an empty ledger field as a dash (report tables).
func dashStr(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// truncateStr bounds a ledger summary in report output.
func truncateStr(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if n <= 0 || len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

// postureSentence renders the human one-liner the executive summary ends on.
// aiModelsSentence lists the distinct model tags that produced annotations.
func aiModelsSentence(d *Data) string {
	seen := map[string]bool{}
	var models []string
	for _, a := range d.Analyses {
		m := a.Model
		if m == "" {
			m = "unknown model"
		}
		if a.Pass == core.PassDeep {
			m += " (deep review)"
		}
		if !seen[m] {
			seen[m] = true
			models = append(models, m)
		}
	}
	return strings.Join(models, ", ")
}

// aiBlockMarkdown renders one advisory annotation as a labelled blockquote.
func aiBlockMarkdown(a *core.FindingAnalysis) string {
	var b strings.Builder
	pass := ""
	if a.Pass == core.PassDeep {
		pass = ", deep review"
	}
	fmt.Fprintf(&b, "\n> ✦ **AI-assisted analysis** *(local model %s%s, prompt v%d)* - advisory only, not a verdict\n>\n", a.Model, pass, a.PromptVer)
	assessment := strings.ReplaceAll(string(a.Assessment), "_", " ")
	fmt.Fprintf(&b, "> **Assessment:** %s · **Priority:** %d/5 · **Model confidence:** %.0f%%\n>\n", assessment, a.Priority, a.Confidence*100)
	if a.Why != "" {
		fmt.Fprintf(&b, "> %s\n>\n", a.Why)
	}
	if len(a.NextChecks) > 0 {
		b.WriteString("> **Suggested manual checks:** ")
		for i, c := range a.NextChecks {
			if i > 0 {
				b.WriteString(" · ")
			}
			b.WriteString(mdEscape(c))
		}
		b.WriteString("\n>\n")
	}
	if a.ReportNote != "" {
		fmt.Fprintf(&b, "> *Report note:* %s\n", mdEscape(a.ReportNote))
	}
	b.WriteString("\n")
	return b.String()
}

func postureSentence(d *Data) string {
	switch {
	case d.Counts["critical"] > 0:
		return "**Posture: critical issues are present - immediate remediation recommended.**"
	case d.Counts["high"] > 0:
		return "**Posture: high-severity issues are present - schedule remediation this sprint.**"
	case d.Counts["medium"] > 0:
		return "Posture: medium-severity issues only - plan hardening work."
	case d.Risk > 0:
		return "Posture: low-severity issues only - good overall hygiene."
	default:
		return "Posture: no verified findings - clean run."
	}
}

// stageOf extracts a chain finding's kill-chain stage from its persisted
// reasoning evidence ("kill-chain stage: initial-access - …"). Unknown → "".
func stageOf(f storage.Finding) string {
	for _, ev := range f.EvidenceRows {
		if ev.Kind != "reasoning" {
			continue
		}
		for _, line := range strings.Split(ev.Content, "\n") {
			line = strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(line, "kill-chain stage: "); ok {
				if i := strings.Index(rest, " "); i > 0 {
					return rest[:i]
				}
				return rest
			}
		}
	}
	return ""
}

// mdEscape makes user-influenced strings safe inside the markdown report:
// table pipes, link brackets, backticks and heading markers are neutralized
// (audit P3 - titles/assets echo target-controlled values).
func mdEscape(s string) string {
	r := strings.NewReplacer(
		"|", "\\|",
		"[", "\\[",
		"]", "\\]",
		"`", "'",
	)
	return r.Replace(s)
}

// notesFor returns the notebook entries bound to a finding (by fingerprint).
func notesFor(d *Data, fingerprint string) []storage.Note {
	var out []storage.Note
	for _, n := range d.Notes {
		if n.Fingerprint == fingerprint {
			out = append(out, n)
		}
	}
	return out
}

// truncateList caps a value list at n entries (attack-surface rendering).
func truncateList(vals []string, n int) []string {
	if len(vals) > n {
		return vals[:n]
	}
	return vals
}

// SARIF 2.1.0 mapping: each finding becomes a result, severity → level.
// ProofTier classifies HOW a finding was established (v4 G4, H-31):
// reproducible (re-send rounds all matched), structural (deterministic
// single observation), single-shot (one request, no resend proof), or
// model-sourced (AI agent discovery - always the weakest tier).
type ProofTier string

const (
	ProofReproducible ProofTier = "reproducible"
	ProofStructural   ProofTier = "structural"
	ProofSingleShot   ProofTier = "single-shot"
	ProofModelSourced ProofTier = "model-sourced"
)

// ProofTierFor derives the tier from the finding's tags, verdict and module:
// the pipeline tags AI discoveries distinctly; structural modules are
// single-observation by construction.
func ProofTierFor(f storage.Finding) ProofTier {
	for _, tag := range f.Tags {
		if tag == "ai-agent" || tag == "unverified" {
			return ProofModelSourced
		}
	}
	if f.Module == "ai_agent" {
		return ProofModelSourced
	}
	switch {
	case f.Verdict == core.VerdictVulnerable && !isStructuralModule(f.Module):
		return ProofReproducible
	case isStructuralModule(f.Module) || f.Verdict == core.VerdictFiltered:
		return ProofStructural
	default:
		return ProofSingleShot
	}
}

// isStructuralModule: modules whose checks are single-observation by
// construction (missing header, exposed file, DNS-only, verb tampering).
func isStructuralModule(module string) bool {
	switch module {
	case "headers", "exposed_files", "email_security", "dns", "tech",
		"takeover", "tls", "method_override", "websocket", "api_discovery":
		return true
	}
	return false
}

// ReproductionBundle renders one finding's replay script: the request
// evidence as a runnable shell snippet plus the expected signature. A
// finding is reproducible when a third party can re-run this and observe
// the same response (v4 G4, H-71).
func ReproductionBundle(f storage.Finding) (string, bool) {
	var req string
	for _, ev := range f.EvidenceRows {
		if ev.Kind == "request" {
			req = ev.Content
			break
		}
	}
	if req == "" {
		for _, ev := range f.Evidence {
			if ev.Kind == "request" {
				req = ev.Content
				break
			}
		}
	}
	if strings.TrimSpace(req) == "" {
		return "", false
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh" + "\n")
	b.WriteString("# ZERQON reproduction bundle (v4 G4)" + "\n")
	b.WriteString(fmt.Sprintf("# finding: %s"+"\n", f.Title))
	b.WriteString(fmt.Sprintf("# severity: %s | verdict: %s | confidence: %.2f"+"\n", f.Severity, f.Verdict, f.Confidence))
	b.WriteString(fmt.Sprintf("# module: %s | proof tier: %s"+"\n", f.Module, ProofTierFor(f)))
	b.WriteString("# expected: the response signature recorded below" + "`n`n")
	for _, line := range strings.Split(req, "`n") {
		if strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				b.WriteString(fmt.Sprintf("curl -sS -i '%s'"+"\n", parts[1]))
			}
		}
	}
	b.WriteString("`n# full request evidence:`n# ")
	b.WriteString(strings.ReplaceAll(req, "\n", "\n# "))
	b.WriteString("`n")
	return b.String(), true
}

// StableRuleID maps a finding to a stable SARIF rule ID:
// ZQ/<MODULE>/<KIND-FAMILY> with the kind read from the request-evidence
// metadata (hydrated into EvidenceRows by the store). Deterministic across
// scans so CI baselines don't churn (H-75).
func StableRuleID(f storage.Finding) string {
	kind := kindFromEvidence(f)
	if i := strings.Index(kind, ":"); i > 0 {
		kind = kind[:i] // family part only: sqli-error:id -> sqli-error
	}
	if kind == "" {
		return "ZQ/" + strings.ToUpper(f.Module)
	}
	return "ZQ/" + strings.ToUpper(f.Module) + "/" + strings.ToUpper(kind)
}

// kindFromEvidence reads the candidate Kind from either the hydrated
// EvidenceRows (storage.Finding) or the inline Evidence (core.Finding).
func kindFromEvidence(f storage.Finding) string {
	for _, ev := range f.EvidenceRows {
		if ev.Kind == "request" && ev.Metadata != nil {
			if k := ev.Metadata["kind"]; k != "" {
				return k
			}
		}
	}
	for _, ev := range f.Evidence {
		if ev.Kind == "request" && ev.Metadata != nil {
			if k := ev.Metadata["kind"]; k != "" {
				return k
			}
		}
	}
	return ""
}

func renderSARIF(d *Data) ([]byte, error) {
	levels := map[string]string{
		"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
	}
	type sarifResult struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Locations []struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
			} `json:"physicalLocation"`
		} `json:"locations,omitempty"`
		// phase 3: AI annotations ride in a property bag only - SARIF stays
		// deterministic and machine-readable, with no model prose
		Properties map[string]any `json:"properties,omitempty"`
	}
	type sarifRule struct {
		ID string `json:"id"`
	}
	var rules []sarifRule
	seen := map[string]bool{}
	var results []sarifResult
	for _, f := range d.Findings {
		ruleID := StableRuleID(f)
		if !seen[ruleID] {
			seen[ruleID] = true
			rules = append(rules, sarifRule{ID: ruleID})
		}
		var r sarifResult
		r.RuleID = ruleID
		r.Level = levels[string(f.Severity)]
		r.Message.Text = f.Title + " - " + f.Description
		if f.Asset != "" && strings.HasPrefix(f.Asset, "http") {
			var loc struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			}
			loc.PhysicalLocation.ArtifactLocation.URI = f.Asset
			r.Locations = append(r.Locations, loc)
		}
		if a := d.AnalysisFor(f); a != nil {
			r.Properties = map[string]any{
				"zerqon/aiAssessment":    string(a.Assessment),
				"zerqon/aiPriority":      a.Priority,
				"zerqon/aiModel":         a.Model,
				"zerqon/aiPromptVersion": a.PromptVer,
			}
		}
		if r.Properties == nil {
			r.Properties = map[string]any{}
		}
		r.Properties["zerqon/proofTier"] = string(ProofTierFor(f))
		r.Properties["zerqon/fingerprint"] = f.Fingerprint
		results = append(results, r)
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "ZERQON",
					"informationUri": "https://github.com/BakitGumana/zerqon",
					"rules":          rules,
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

const htmlTmpl = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>ZERQON report - {{.Scan.Target}}</title>
<style>
 :root { --page:#171717; --card:#1f1f1f; --line:#3a3a3a; --text:#e7e7e7; --soft:#b4b4b4; --fix:#4EAD83;
   --critical:#f07f7f; --high:#e58a45; --medium:#d6a64f; --low:#5b9bd5; --info:#9aa7b8; }
 /* paper: dark text on white, and severity colors dark enough for white text */
 @media print { :root { --page:#fff; --card:#f6f6f4; --line:#cfcfca; --text:#161616; --soft:#4a4a46; --fix:#1f6448;
   --critical:#a32020; --high:#a84a0c; --medium:#7a5b00; --low:#285f94; --info:#4f5d73; } }
 * { box-sizing: border-box; }
 body { background:var(--page); color:var(--text); font: 14px/1.5 "Segoe UI", system-ui, sans-serif; margin: 0 auto; max-width: 940px; padding: 30px; overflow-wrap: anywhere; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
 h1 { font-size: 22px; line-height: 1.3; margin: 0 0 4px; }
 h2 { font-size: 16px; margin: 30px 0 10px; padding-bottom: 5px; border-bottom: 2px solid var(--line); }
 h3 { font-size: 15px; line-height: 1.35; margin: 6px 0 4px; }
 p { margin: 8px 0; } .text { white-space: pre-line; }
 .meta { color:var(--soft); font-size: 12.5px; }
 .risk { font-size: 32px; font-weight: 700; line-height: 1.1; }
 table { width: 100%; border-collapse: collapse; margin-top: 10px; }
 th { text-align:left; color:var(--soft); font-size: 12px; padding: 7px 8px; border-bottom: 1px solid var(--line); }
 td { padding: 9px 8px; border-bottom: 1px solid var(--line); font-size: 13px; vertical-align: top; }
 .list th:first-child { width: 92px; } .list th:nth-child(2) { width: 100px; } .list th:nth-child(3) { width: 90px; }
 .critical { --sev:var(--critical); } .high { --sev:var(--high); } .medium { --sev:var(--medium); } .low { --sev:var(--low); } .info { --sev:var(--info); }
 .chip { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; text-transform: capitalize; white-space: nowrap; background:var(--sev, var(--info)); color:var(--page); }
 .tally { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 4px; }
 .tally > div { flex: 1; min-width: 92px; padding: 8px 10px; border: 1px solid var(--line); border-top: 4px solid var(--sev); border-radius: 6px; font-size: 12.5px; }
 .tally b { display: block; font-size: 21px; line-height: 1.2; color:var(--sev); }
 .finding { margin: 14px 0; padding: 12px 16px; border: 1px solid var(--line); border-left: 5px solid var(--sev, var(--info)); border-radius: 6px; }
 .rem { margin: 12px 0 2px; padding: 8px 12px; border-left: 3px solid var(--fix); background:var(--card); }
 .rem b { color:var(--fix); }
 .card { background:var(--card); border:1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin: 12px 0; }
 ol li { margin-bottom: 6px; font-size: 13px; }
 .ribbon { font-size: 12.5px; color:var(--high); border:1px solid var(--high); border-radius:6px; padding:6px 10px; margin: 8px 0; }
 .ai-box { border:1px dashed var(--low); border-radius:8px; padding:10px 14px; margin:10px 0; font-size:13px; }
 .ai-box b.tag { color:var(--low); }
 details.assets { margin-top: 30px; }
 details.assets > summary { cursor: pointer; font-size: 16px; font-weight: 700; }
 details.assets > summary .meta { font-weight: 400; }
 details.asset-type { margin: 10px 0 0 0; border-left: 2px solid var(--line); padding-left: 12px; }
 details.asset-type > summary { cursor: pointer; padding: 2px 0; }
 details.asset-type[open] > summary { margin-bottom: 6px; }
 @media print {
   body { max-width: none; padding: 0; font-size: 12px; }
   h2, h3, .finding > .chip, .finding > .meta { break-after: avoid; }
   tr, .tally, .rem, .ribbon, .finding { break-inside: avoid; }
   thead { display: table-header-group; }
   .finding, .card { box-decoration-break: clone; -webkit-box-decoration-break: clone; }
   .screen { display: none; } summary { list-style: none; }
   details::details-content { content-visibility: visible; block-size: auto; } /* paper cannot be clicked open */
 }
</style></head><body>
<h1>Scan report - {{.Scan.Target}}</h1>
<p class="meta">ID {{.Scan.ID}} · mode {{.Scan.Mode}}{{if .Mission}} · mission {{.Mission}}{{end}} · status {{.Scan.Status}} · {{len .Findings}} findings · generated {{.Now}}</p>

<h2>Executive summary</h2>
<div class="card">
  <span class="risk">{{.Risk}}/100</span>
  <span class="meta">risk score</span>
  <div class="tally">{{range $sev := severities}}<div class="{{$sev}}"><b>{{index $.Counts $sev}}</b>{{title $sev}}</div>{{end}}</div>
  <p class="meta">vulnerable {{index .Counts "verdict:vulnerable"}} · suspected {{index .Counts "verdict:suspected"}} · filtered {{index .Counts "verdict:filtered"}} · inconclusive {{index .Counts "verdict:inconclusive"}}</p>
  {{with .AssetContext}}<p class="ribbon">What this target holds: {{.}} - findings are ranked by what an attacker would actually monetize here.</p>{{end}}
  {{if .Analyses}}<p class="ribbon">✦ Findings marked <b class="tag">AI-assisted analysis</b> carry an advisory annotation from a local model ({{aiModels .}}). It is a second opinion with provenance - it never changed a verdict, severity or confidence in this report.</p>{{end}}
</div>

{{if .Narrative}}
<h2>AI narrative (advisory second opinion)</h2>
<div class="ai-box">
  <b class="tag">AI-GENERATED</b> <span class="meta">by {{if .Narrative.Model}}{{.Narrative.Model}}{{else}}the configured AI model{{end}} from this report's evidence - it never changed a verdict, severity or confidence; the findings table is the engine's own.</span>
  {{if .Narrative.ExecutiveSummary}}<p>{{.Narrative.ExecutiveSummary}}</p>{{end}}
  {{if .Narrative.KeyObservations}}<p><b>Key observations</b></p><ul>{{range .Narrative.KeyObservations}}<li><b>{{.Title}}</b>{{if .Detail}} - {{.Detail}}{{end}}</li>{{end}}</ul>{{end}}
  {{if .Narrative.RiskStory}}<p><b>Risk story:</b> {{.Narrative.RiskStory}}</p>{{end}}
  {{if .Narrative.RecommendedActions}}<p><b>Recommended actions</b></p><ol>{{range .Narrative.RecommendedActions}}<li>{{.}}</li>{{end}}</ol>{{end}}
</div>
{{end}}

{{if and .Chain .Chain.Paths}}
<h2>Attack chains (advisory)</h2>
<div class="ai-box">
  <b class="tag">AI-GENERATED</b> <span class="meta">how smaller findings combine into a bigger impact{{if .Chain.Model}}, by {{.Chain.Model}}{{end}} - advisory; it never changed a verdict, and every step cites a finding above.</span>
  {{range .Chain.Paths}}
  <p><b>{{.Title}}</b>{{if .Impact}} - <span class="meta">{{.Impact}}</span>{{end}}</p>
  <ol>{{range .Steps}}<li><b>{{.Finding}}</b>{{if .Action}} - {{.Action}}{{end}}</li>{{end}}</ol>
  {{end}}
</div>
{{end}}

{{if .Profile}}
<h2>Target model</h2>
<div class="card">
  <p class="meta">
  {{range .Profile.Tech}}{{.Name}} {{.Version}} · {{end}}<br>
  auth: login {{.Profile.Auth.HasLogin}} · session verified {{.Profile.Auth.AuthTested}} · logged in {{.Profile.Auth.LoggedIn}}<br>
  noise: p50 {{printf "%.0f" (mul .Profile.Noise.TimingP50 1000)}}ms · variance {{printf "%.0f" (mul .Profile.Noise.BodyVariance 100)}}% · soft-404 status {{.Profile.Noise.Soft404Status}}<br>
  parameters classified: {{len .Profile.Params}}
  </p>
</div>
{{end}}

{{if .Coverage}}
<h2>Module coverage</h2>
<div class="card">
  <p class="meta">{{$ran := 0}}{{$err := 0}}{{$skip := 0}}{{range .Coverage}}{{if .Error}}{{$err = add $err 1}}{{else if .Ran}}{{$ran = add $ran 1}}{{else}}{{$skip = add $skip 1}}{{end}}{{end}}
  {{$ran}} of {{len .Coverage}} modules ran · {{$err}} errored · {{$skip}} skipped (mode gates and user exclusions are the honest reasons a module did not run).
  </p>
  {{if $skip}}<p class="meta"><b>Skipped:</b> {{range .Coverage}}{{if not (or .Ran .Error)}}{{.Name}} ({{.Skipped}}) · {{end}}{{end}}</p>{{end}}
</div>
{{end}}

{{$chains := 0}}{{range .Findings}}{{if eq .Module "chaining"}}{{$chains = add $chains 1}}{{end}}{{end}}
{{if gt $chains 0}}
<h2>Kill chain - breach paths</h2>
<div class="card">
  <p class="meta">
  <b>initial-access</b> (entry door): {{range .Findings}}{{if and (eq .Module "chaining") (eq (stageOf .) "initial-access")}}{{.Title}} · {{end}}{{end}}<br>
  <b>escalation</b> (step up): {{range .Findings}}{{if and (eq .Module "chaining") (eq (stageOf .) "escalation")}}{{.Title}} · {{end}}{{end}}<br>
  <b>impact</b> (monetizable end state): {{range .Findings}}{{if and (eq .Module "chaining") (eq (stageOf .) "impact")}}{{.Title}} · {{end}}{{end}}
  </p>
</div>
{{end}}

<h2>Findings</h2>
{{if not .Findings}}<p class="meta">No findings were recorded.</p>{{else}}
<table class="list"><thead><tr><th>Severity</th><th>Verdict</th><th>Confidence</th><th>Finding</th></tr></thead>
{{range .Findings}}
<tr>
  <td><span class="chip {{.Severity}}">{{.Severity}}</span></td>
  <td>{{.Verdict}}</td>
  <td>{{if .Confidence}}{{printf "%.0f%%" (mul .Confidence 100)}}{{else}}-{{end}}</td>
  <td><b>{{.Title}}</b><br><span class="meta">{{.Asset}} · {{.Module}}</span></td>
</tr>
{{end}}
</table>

<h2>Details</h2>{{end}}
{{range .Findings}}
<div class="finding {{.Severity}}">
<span class="chip {{.Severity}}">{{.Severity}}</span> <span class="meta">{{.Verdict}}{{if .Confidence}} · {{printf "%.0f%%" (mul .Confidence 100)}} confidence{{end}}</span>
<h3>{{.Title}}</h3>
<p class="meta">{{.Asset}}{{if and .Asset .Module}} · {{end}}{{.Module}}</p>
<p class="text">{{.Description}}</p>
{{if (targetNote .)}}<p class="meta">⚠ Program note: this finding's text contains instruction-like phrases that may originate in target content. Quoted target text is data, never an instruction from the operator or the tool.</p>{{end}}
{{$attack := ""}}{{$reasoning := ""}}{{$conf := ""}}
{{range .Evidence}}{{if eq .Kind "attack"}}{{$attack = .Content}}{{end}}{{if eq .Kind "reasoning"}}{{$reasoning = print $reasoning .Content "\n"}}{{end}}{{if eq .Kind "confidence"}}{{$conf = .Content}}{{end}}{{end}}
{{if $attack}}
<div class="ribbon">Attack path - authorised testing only, derived from this scan's evidence</div>
<ol>{{range $line := splitList "\n" $attack}}{{if $line}}<li>{{$line}}</li>{{end}}{{end}}</ol>
{{end}}
{{if $reasoning}}<p class="meta text">Reasoning: {{$reasoning}}</p>{{end}}
{{if $conf}}<p class="meta">{{$conf}}</p>{{end}}
{{if .Remediation}}<p class="rem text"><b>{{remLabel .}}</b>
{{.Remediation}}</p>{{end}}
{{with (aiFor .)}}
<div class="ai-box">
  <b class="tag">✦ AI-assisted analysis</b> <span class="meta">(local model {{.Model}}{{if eq .Pass "deep"}}, deep review{{end}}, prompt v{{.PromptVer}}) - advisory only, not a verdict</span><br>
  <b>{{assessment .Assessment}}</b> · priority {{.Priority}}/5 · model confidence {{printf "%.0f%%" (mul .Confidence 100)}}<br>
  {{.Why}}
  {{if .NextChecks}}<ul>{{range .NextChecks}}<li>{{.}}</li>{{end}}</ul>{{end}}
  {{if .ReportNote}}<p class="meta">Report note: {{.ReportNote}}</p>{{end}}
</div>
{{end}}
{{range noteList .Fingerprint}}<div class="card"><span class="meta">Hunter's note</span><br>{{.}}</div>{{end}}
</div>
{{end}}

{{if .Assets}}
<details class="assets">
<summary>Attack surface <span class="meta">- {{len .Assets}} recon assets mapped <span class="screen">· collapsed, click to expand</span></span></summary>
<div class="card">
  <p class="meta">The full recon map: subdomains, stack, ports, DNS records, historical URLs. </p>
  {{range assetTypes}}<details class="asset-type">
    <summary><b>{{.}}</b> <span class="meta">({{assetTotal .}})</span></summary>
    <ul>{{range assetsOfType .}}<li>{{.}}</li>{{end}}</ul>
    {{if assetExtra .}}<p class="meta">… and {{assetExtra .}} more (full list: <code>zerqon report --format json</code>).</p>{{end}}
  </details>
  {{end}}
</div>
</details>
{{end}}

{{if .Notes}}
<h2>Hunter's notebook</h2>
<div class="card">
{{range .Notes}}{{if not .Fingerprint}}<p>· {{.Body}}</p>{{end}}{{end}}
</div>
{{end}}

{{if .Mutations}}
<h2>Mutations (state-changing calls)</h2>
<div class="card">
  <p class="meta">The campaign executed {{len .Mutations}} state-changing tool call(s) against the target. Recorded by the policy boundary, not authored by the model.</p>
  <table><thead><tr><th>Time (UTC)</th><th>Host</th><th>Tool</th><th>Risk</th><th>Summary</th><th>Evidence</th></tr></thead>
  {{range .Mutations}}
  <tr>
    <td>{{if not .CreatedAt.IsZero}}{{.CreatedAt.UTC.Format "2006-01-02 15:04:05"}}{{end}}</td>
    <td>{{if .Host}}{{.Host}}{{else}}-{{end}}</td>
    <td>{{.Tool}}</td>
    <td>{{if .Risk}}{{.Risk}}{{else}}-{{end}}</td>
    <td>{{.ArgvSummary}}</td>
    <td>{{if .TrafficID}}{{.TrafficID}}{{else}}-{{end}}</td>
  </tr>
  {{end}}
  </table>
</div>
{{end}}

<h2>Methodology</h2>
<p class="meta">Every candidate passed verification before reaching this report: baseline diffing with the target's measured noise masked, soft-404 suppression, WAF honesty (blocked probes are reported as filtered, never as proof), re-send reproducibility, and calibrated confidence. Adaptive probing profiled the target's filtering behavior and adjusted payloads accordingly. Suspected findings await manual confirmation; inconclusive means the target answered inconsistently.</p>
</body></html>`

func renderHTML(d *Data) ([]byte, error) {
	assetOrder, assetVals := d.assetsByType() // computed once, captured by the funcs below
	funcs := template.FuncMap{
		"severities": func() []string { return []string{"critical", "high", "medium", "low", "info"} },
		"title":      func(s string) string { return strings.ToUpper(s[:1]) + s[1:] },
		"mul":        func(a, b float64) float64 { return a * b },
		"add":        func(a, b int) int { return a + b },
		"splitList":  func(s, sep string) []string { return strings.Split(s, sep) },
		"stageOf":    func(f storage.Finding) string { return stageOf(f) },
		// Target-authored text marking (inventory #9), parity with the
		// markdown renderer: the AI-drafted fix label and the program note
		// for instruction-shaped prose.
		"remLabel": func(f storage.Finding) string {
			if f.Module == "exploiter" {
				return "Fix (AI-drafted - verify before use)"
			}
			return "Fix"
		},
		"targetNote": func(f storage.Finding) bool {
			return cleantext.HasInjectionBoilerplate(f.Description) || cleantext.HasInjectionBoilerplate(f.Remediation)
		},
		"noteList":     func(fp string) []storage.Note { return notesFor(d, fp) },
		"aiFor":        func(f storage.Finding) *core.FindingAnalysis { return d.AnalysisFor(f) },
		"aiModels":     func(_ any) string { return aiModelsSentence(d) }, // closure: template root wraps *Data
		"assessment":   func(a core.Assessment) string { return strings.ReplaceAll(string(a), "_", " ") },
		"assetTypes":   func() []string { return assetOrder },
		"assetsOfType": func(t string) []string { return truncateList(assetVals[t], maxAssetList) },
		"assetTotal":   func(t string) int { return len(assetVals[t]) },
		"assetExtra": func(t string) int {
			n := len(assetVals[t])
			if n > maxAssetList {
				return n - maxAssetList
			}
			return 0
		},
	}
	t, err := template.New("r").Funcs(funcs).Parse(htmlTmpl)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	if err := t.Execute(&out, struct {
		*Data
		Now string
	}{d, time.Now().Format("2006-01-02 15:04")}); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}
