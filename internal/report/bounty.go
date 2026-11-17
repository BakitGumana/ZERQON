package report

// Bounty-submission export (Session 3e): an impact-first markdown
// template shaped like what a triage team actually reads — impact
// statement, attack path, reproduction, evidence, suggested severity.
// The workspace's asset-value context leads the submission, because
// "this IDOR exposes 40,000 student PII records" ranks a program's
// priority better than "medium severity" ever will.

import (
	"fmt"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// Bounty renders the impact-first submission template for one scan.
func Bounty(d *Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vulnerability submission — %s\n\n", d.Scan.Target)
	fmt.Fprintf(&b, "*Generated from an authorized Roast My Website assessment (%s mode, %d requests). All testing was performed against a target I am authorized to test.*\n",
		d.Scan.Mode, d.Scan.Requests)

	// ---- impact first ----
	b.WriteString("\n## Impact\n\n")
	if ctx := d.AssetContext(); ctx != "" {
		fmt.Fprintf(&b, "**The target holds:** %s.\n\n", ctx)
	}
	// chains lead: combined breach narratives beat individual findings
	type item struct {
		title, desc, sev, verdict string
		asset                     string
		attack                    []string
		request                   string
		response                  string
	}
	var items []item
	pick := func(f storage.Finding) item {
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
	for _, f := range d.Findings {
		if f.Module == "chaining" {
			items = append(items, pick(f))
		}
	}
	if len(items) > 0 {
		top := items[0]
		fmt.Fprintf(&b, "**Strongest breach path:** %s — %s\n\n", top.title, firstSentence(top.desc))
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
	fmt.Fprintf(&b, "**%s** — based on %d vulnerable / %d suspected verified findings (full severity spread: critical %d, high %d, medium %d, low %d).\n",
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
				fmt.Fprintf(&b, "- **%s:** %s\n", f.Title, f.Remediation)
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
