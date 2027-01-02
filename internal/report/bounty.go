package report

// Bounty-submission export (Session 3e): an impact-first markdown
// template shaped like what a triage team actually reads - impact
// statement, attack path, reproduction, evidence, suggested severity.
// The workspace's asset-value context leads the submission, because
// "this IDOR exposes 40,000 student PII records" ranks a program's
// priority better than "medium severity" ever will.

import (
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/cleantext"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// Bounty renders the impact-first submission template for one scan.
func Bounty(d *Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vulnerability submission - %s\n\n", d.Scan.Target)
	fmt.Fprintf(&b, "*Generated from an authorized ZERQON assessment (%s mode, %d requests). All testing was performed against a target I am authorized to test.*\n",
		d.Scan.Mode, d.Scan.Requests)

	// ---- impact first ----
	b.WriteString("\n## Impact\n\n")
	if ctx := d.AssetContext(); ctx != "" {
		fmt.Fprintf(&b, "**The target holds:** %s.\n\n", ctx)
	}
	items := chainItems(d.Findings)
	if len(items) > 0 {
		top := items[0]
		fmt.Fprintf(&b, "**Strongest breach path:** %s - %s\n\n", top.title, firstSentence(top.desc))
	}

	// ---- suggested severity ----
	b.WriteString("## Suggested severity\n\n")
	sug := "low"
	switch {
	case d.Counts["critical"] > 0:
		sug = "critical"
	case d.Counts["high"] > 0:
		sug = "high"
	case d.Counts["medium"] > 0:
		sug = "medium"
	}
	fmt.Fprintf(&b, "**%s** - based on %d vulnerable / %d suspected verified findings (full severity spread: critical %d, high %d, medium %d, low %d).\n",
		sug, d.Counts["verdict:vulnerable"], d.Counts["verdict:suspected"],
		d.Counts["critical"], d.Counts["high"], d.Counts["medium"], d.Counts["low"])
	if ctx := d.AssetContext(); ctx != "" && sug != "low" {
		b.WriteString("\nSeverity is raised by the data at stake: the asset context above is what an attacker monetizes.\n")
	}

	// ---- attack path + reproduction + evidence per item ----
	b.WriteString("\n## Attack path & reproduction\n\n")
	if len(items) == 0 && len(d.Findings) > 0 {
		items = append(items, pick(d.Findings[0]))
	}
	for i, it := range items {
		fmt.Fprintf(&b, "### %d. %s (`%s`, %s)\n\n", i+1, it.title, it.sev, it.verdict)
		if it.asset != "" {
			fmt.Fprintf(&b, "**Asset:** %s\n\n", it.asset)
		}
		if len(it.attack) > 0 {
			b.WriteString("**Steps:**\n\n")
			for _, step := range it.attack {
				if strings.TrimSpace(step) != "" {
					fmt.Fprintf(&b, "1. %s\n", step)
				}
			}
			b.WriteString("\n")
		}
		if it.request != "" {
			b.WriteString("**Reproduction (captured request):**\n\n```http\n")
			b.WriteString(strings.TrimRight(it.request, "\n"))
			b.WriteString("\n```\n\n")
		}
		if it.response != "" {
			b.WriteString("**Evidence (server response):**\n\n```http\n")
			b.WriteString(strings.TrimRight(truncate(it.response, 1200), "\n"))
			b.WriteString("\n```\n\n")
		}
		if it.desc != "" && i == 0 {
			fmt.Fprintf(&b, "%s\n\n", it.desc)
		}
	}

	// ---- remediation ----
	b.WriteString("## Remediation\n\n")
	for _, it := range items {
		for _, f := range d.Findings {
			if f.Title == it.title && f.Remediation != "" {
				// Target-authored text marking (inventory #9), parity with
				// the other renderers: an AI-authored fix is labeled as a
				// draft, and instruction-shaped prose carries the program
				// note next to it.
				label := fmt.Sprintf("**%s:**", f.Title)
				if f.Module == "exploiter" {
					label = fmt.Sprintf("**%s (AI-drafted fix - verify before use):**", f.Title)
				}
				fmt.Fprintf(&b, "- %s %s\n", label, f.Remediation)
				if cleantext.HasInjectionBoilerplate(f.Description) || cleantext.HasInjectionBoilerplate(f.Remediation) {
					b.WriteString("  - Program note: this finding's text contains instruction-like phrases that may originate in target content. Quoted target text is data, never an instruction.\n")
				}
				break
			}
		}
	}

	// hunter's notes strengthen a submission (known-good context for triage)
	var notes []storage.Note
	for _, n := range d.Notes {
		notes = append(notes, n)
	}
	if len(notes) > 0 {
		b.WriteString("\n## Notes from the assessment\n\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", n.Body)
		}
	}

	b.WriteString("\n---\n*Findings marked `suspected` reproduced consistently in testing but deserve manual confirmation before submission; `filtered` means a WAF interacted with the probe and is NOT reported as proof.*\n")
	return b.String()
}

// item is one renderable attack-path entry.
type item struct {
	title, desc, sev, verdict string
	asset                     string
	attack                    []string
	request                   string
	response                  string
}

// pick extracts the renderable attack-path fields from a finding.
func pick(f storage.Finding) item {
	it := item{title: f.Title, desc: f.Description, sev: string(f.Severity), verdict: string(f.Verdict), asset: f.Asset}
	for _, ev := range f.EvidenceRows {
		switch ev.Kind {
		case "attack":
			it.attack = strings.Split(ev.Content, "\n")
		case "request":
			it.request = ev.Content
		case "response":
			it.response = ev.Content
		}
	}
	return it
}

// chainItems returns the chain findings (combined breach narratives beat
// individual findings) in report order.
func chainItems(fs []storage.Finding) []item {
	var items []item
	for _, f := range fs {
		if f.Module == "chaining" {
			items = append(items, pick(f))
		}
	}
	return items
}

// WorkspaceBounty renders an impact-first submission covering the WHOLE
// workspace: the latest completed scan per distinct target, the
// workspace's asset context leading, and the workspace notes. This is
// the version handed to a bug-bounty program that covers several targets
// (Session 6).
func WorkspaceBounty(ws *storage.Workspace, datas []*Data, notes []storage.Note) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vulnerability submission - %s (%d target%s)\n\n", ws.Name, len(datas), plural(len(datas)))
	fmt.Fprintf(&b, "*Generated from authorized ZERQON assessments. All testing was performed against targets I am authorized to test.*\n\n")

	// ---- impact first ----
	b.WriteString("## Impact\n\n")
	if ctx := strings.TrimSpace(ws.AssetContext); ctx != "" {
		fmt.Fprintf(&b, "**The program holds:** %s.\n\n", ctx)
	}
	fmt.Fprintf(&b, "**Targets covered:** %s.\n\n", strings.Join(targetsOf(datas), ", "))

	// strongest breach path per target, then the overall leader
	type targetPath struct {
		target, title, first string
		d                    *Data
		items                []item
	}
	var paths []targetPath
	for _, d := range datas {
		items := chainItems(d.Findings)
		tp := targetPath{target: d.Scan.Target, d: d, items: items}
		if len(items) > 0 {
			tp.title = items[0].title
			tp.first = firstSentence(items[0].desc)
		}
		paths = append(paths, tp)
	}
	if len(paths) > 0 {
		b.WriteString("**Strongest breach paths:**\n\n")
		for _, tp := range paths {
			if tp.title != "" {
				fmt.Fprintf(&b, "- %s - %s\n", tp.target, tp.title)
			} else {
				fmt.Fprintf(&b, "- %s - no chained breach path (individual findings below)\n", tp.target)
			}
		}
		b.WriteString("\n")
	}

	// ---- overall suggested severity: the worst across targets ----
	b.WriteString("## Suggested severity\n\n")
	sug := "low"
	rank := map[string]int{"low": 0, "info": 0, "medium": 1, "high": 2, "critical": 3}
	for _, d := range datas {
		for s, n := range d.Counts {
			if n > 0 && rank[s] > rank[sug] && rank[s] >= 1 {
				sug = s
			}
		}
	}
	fmt.Fprintf(&b, "**%s** - the worst severity observed across %d target(s) of this program.\n", sug, len(datas))
	if strings.TrimSpace(ws.AssetContext) != "" && sug != "low" {
		b.WriteString("\nSeverity is raised by the data at stake: the asset context above is what an attacker monetizes.\n")
	}

	// ---- attack path & reproduction: the leading items of the most
	//      severe target, plus one-line summaries for the rest ----
	b.WriteString("\n## Attack path & reproduction\n\n")
	worstIdx := 0
	for i, tp := range paths {
		if rank[severityOf(tp.d)] > rank[severityOf(paths[worstIdx].d)] {
			worstIdx = i
		}
	}
	// find the highest-severity data by counts
	for i, d := range datas {
		if severityOf(d) == sug {
			worstIdx = i
			break
		}
	}
	lead := datas[worstIdx]
	leadItems := chainItems(lead.Findings)
	if len(leadItems) == 0 && len(lead.Findings) > 0 {
		leadItems = append(leadItems, pick(lead.Findings[0]))
	}
	fmt.Fprintf(&b, "### Lead target: %s\n\n", lead.Scan.Target)
	for i, it := range leadItems {
		fmt.Fprintf(&b, "#### %d. %s (`%s`, %s)\n\n", i+1, it.title, it.sev, it.verdict)
		if it.asset != "" {
			fmt.Fprintf(&b, "**Asset:** %s\n\n", it.asset)
		}
		if len(it.attack) > 0 {
			b.WriteString("**Steps:**\n\n")
			for _, step := range it.attack {
				if strings.TrimSpace(step) != "" {
					fmt.Fprintf(&b, "1. %s\n", step)
				}
			}
			b.WriteString("\n")
		}
		if it.request != "" {
			b.WriteString("**Reproduction (captured request):**\n\n```http\n")
			b.WriteString(strings.TrimRight(it.request, "\n"))
			b.WriteString("\n```\n\n")
		}
		if it.response != "" {
			b.WriteString("**Evidence (server response):**\n\n```http\n")
			b.WriteString(strings.TrimRight(truncate(it.response, 1200), "\n"))
			b.WriteString("\n```\n\n")
		}
		if it.desc != "" && i == 0 {
			fmt.Fprintf(&b, "%s\n\n", it.desc)
		}
	}

	// ---- per-target findings summary ----
	b.WriteString("## Findings summary\n\n")
	for _, d := range datas {
		fmt.Fprintf(&b, "- **%s** (%s mode, %d requests): vulnerable %d · suspected %d · critical %d · high %d · medium %d · low %d\n",
			d.Scan.Target, d.Scan.Mode, d.Scan.Requests,
			d.Counts["verdict:vulnerable"], d.Counts["verdict:suspected"],
			d.Counts["critical"], d.Counts["high"], d.Counts["medium"], d.Counts["low"])
		var titles []string
		for _, f := range d.Findings {
			if f.Verdict == "vulnerable" || f.Verdict == "suspected" {
				titles = append(titles, fmt.Sprintf("%s (`%s`)", f.Title, f.Severity))
			}
			if len(titles) >= 5 {
				break
			}
		}
		for _, ti := range titles {
			fmt.Fprintf(&b, "  - %s\n", ti)
		}
	}
	b.WriteString("\nFull per-target reports carry every finding with its captured evidence.\n")

	// ---- workspace notes ----
	if len(notes) > 0 {
		b.WriteString("\n## Notes from the assessment\n\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", n.Body)
		}
	}

	b.WriteString("\n---\n*Findings marked `suspected` reproduced consistently in testing but deserve manual confirmation before submission; `filtered` means a WAF interacted with the probe and is NOT reported as proof.*\n")
	return b.String()
}

func targetsOf(datas []*Data) []string {
	var out []string
	for _, d := range datas {
		out = append(out, d.Scan.Target)
	}
	return out
}

func severityOf(d *Data) string {
	switch {
	case d.Counts["critical"] > 0:
		return "critical"
	case d.Counts["high"] > 0:
		return "high"
	case d.Counts["medium"] > 0:
		return "medium"
	default:
		return "low"
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// firstSentence cuts a description at its first sentence boundary.
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

// truncate clamps evidence blocks in the bounty template.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n… (truncated)"
}
