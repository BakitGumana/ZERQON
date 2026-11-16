// Package report renders stored scans as HTML, JSON, Markdown, or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// Data is everything a renderer needs.
type Data struct {
	Scan     *storage.ScanRow
	Findings []storage.Finding
	Counts   map[string]int
	Profile  *core.TargetModel `json:"profile,omitempty"` // target model when the scan ran with the reasoning layer
	Now      string            `json:"now"`
	Risk     int               `json:"risk"`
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
	return &Data{
		Scan:     scan,
		Findings: findings,
		Counts:   counts,
		Profile:  profile,
		Now:      time.Now().Format("2006-01-02 15:04"),
		Risk:     storage.RiskScore(counts),
	}, nil
}

// Render renders d in the given format: html|json|markdown|sarif.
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
	default:
		return nil, fmt.Errorf("unknown format %q (html|json|markdown|sarif)", format)
	}
}

func renderMarkdown(d *Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Scan report — %s\n\n", d.Scan.Target)
	fmt.Fprintf(&b, "- Scan ID: `%s`\n- Mode: %s\n- Status: %s\n- Requests: %d\n- Generated: %s\n",
		d.Scan.ID, d.Scan.Mode, d.Scan.Status, d.Scan.Requests, d.Now)

	// ---- executive summary ----
	b.WriteString("\n## Executive summary\n\n")
	fmt.Fprintf(&b, "**Risk score: %d/100** — %d findings (", d.Risk, len(d.Findings))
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
	b.WriteString(postureSentence(d))
	b.WriteString("\n")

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
		fmt.Fprintf(&b, "- **Noise profile:** p50 %.0fms, body variance %.0f%%, soft-404 status %d — thresholds auto-calibrated from this\n",
			p.Noise.TimingP50*1000, p.Noise.BodyVariance*100, p.Noise.Soft404Status)
		fmt.Fprintf(&b, "- **Parameters classified:** %d\n", len(p.Params))
	}

	// ---- findings summary table ----
	b.WriteString("\n## Findings\n\n")
	fmt.Fprintf(&b, "| Severity | Verdict | Confidence | Title |\n|---|---|---|---|\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "| %s | %s | %.0f%% | %s |\n", f.Severity, f.Verdict, f.Confidence*100, f.Title)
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
			fmt.Fprintf(&b, "**Remediation:** %s\n\n", f.Remediation)
		}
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

// postureSentence renders the human one-liner the executive summary ends on.
func postureSentence(d *Data) string {
	switch {
	case d.Counts["critical"] > 0:
		return "**Posture: critical issues are present — immediate remediation recommended.**"
	case d.Counts["high"] > 0:
		return "**Posture: high-severity issues are present — schedule remediation this sprint.**"
	case d.Counts["medium"] > 0:
		return "Posture: medium-severity issues only — plan hardening work."
	case d.Risk > 0:
		return "Posture: low-severity issues only — good overall hygiene."
	default:
		return "Posture: no verified findings — clean run."
	}
}

// SARIF 2.1.0 mapping: each finding becomes a result, severity → level.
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
	}
	type sarifRule struct {
		ID string `json:"id"`
	}
	var rules []sarifRule
	seen := map[string]bool{}
	var results []sarifResult
	for _, f := range d.Findings {
		if !seen[f.Module] {
			seen[f.Module] = true
			rules = append(rules, sarifRule{ID: "RMW/" + f.Module})
		}
		var r sarifResult
		r.RuleID = "RMW/" + f.Module
		r.Level = levels[string(f.Severity)]
		r.Message.Text = f.Title + " — " + f.Description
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
		results = append(results, r)
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "Roast My Website",
					"informationUri": "https://github.com/IloveSinigang666/roastmywebsite",
					"rules":          rules,
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

const htmlTmpl = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>RMW Report — {{.Scan.Target}}</title>
<style>
 body { background:#0B0E14; color:#E8EBF2; font-family: system-ui, sans-serif; margin: 0 auto; max-width: 940px; padding: 30px; }
 h1 { font-size: 20px; } h2 { font-size: 14px; text-transform: uppercase; letter-spacing: .05em; color:#99A1B3; margin-top: 30px; } h3 { margin-top: 24px; font-size: 15px; }
 .meta { color:#99A1B3; font-size: 13px; }
 .risk { font-size: 34px; font-weight: 700; font-family: monospace; }
 table { width: 100%; border-collapse: collapse; margin-top: 16px; }
 th { text-align:left; color:#99A1B3; font-size: 11px; text-transform: uppercase; padding: 8px; border-bottom: 1px solid #232A38; }
 td { padding: 10px 8px; border-bottom: 1px solid #232A38; font-size: 13px; vertical-align: top; }
 .chip { padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; font-family: monospace; }
 .critical { background:#FF5C74; color:#160907; } .high { background:#FF9346; color:#180f06; }
 .medium { background:#F5C542; color:#171204; } .low { background:#4DA8FF; color:#081019; }
 .info { background:transparent; color:#99A1B3; border: 1px solid #232A38; }
 .rem { color:#3DD68C; font-size: 12px; }
 .card { background:#11151D; border:1px solid #232A38; border-radius: 10px; padding: 16px 18px; margin: 12px 0; }
 ol li { margin-bottom: 6px; font-size: 13px; }
 .ribbon { font-size: 11px; color:#FF9346; border:1px solid rgba(255,147,70,.35); border-radius:6px; padding:6px 10px; margin: 8px 0; }
</style></head><body>
<h1>Scan report — {{.Scan.Target}}</h1>
<p class="meta">ID {{.Scan.ID}} · mode {{.Scan.Mode}} · status {{.Scan.Status}} · {{len .Findings}} findings · generated {{.Now}}</p>

<h2>Executive summary</h2>
<div class="card">
  <span class="risk">{{.Risk}}/100</span>
  <p class="meta">critical {{index .Counts "critical"}} · high {{index .Counts "high"}} · medium {{index .Counts "medium"}} · low {{index .Counts "low"}} · vulnerable {{index .Counts "verdict:vulnerable"}} · suspected {{index .Counts "verdict:suspected"}} · filtered {{index .Counts "verdict:filtered"}} · inconclusive {{index .Counts "verdict:inconclusive"}}</p>
</div>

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

<h2>Findings</h2>
<table><tr><th>Severity</th><th>Verdict</th><th>Conf.</th><th>Finding</th></tr>
{{range .Findings}}
<tr>
  <td><span class="chip {{.Severity}}">{{.Severity}}</span></td>
  <td>{{.Verdict}}</td>
  <td>{{printf "%.0f%%" (mul .Confidence 100)}}</td>
  <td><b>{{.Title}}</b><br><span class="meta">{{.Asset}} · {{.Module}}</span></td>
</tr>
{{end}}
</table>

<h2>Details</h2>
{{range .Findings}}
<h3>{{.Title}} <span class="chip {{.Severity}}">{{.Severity}}</span> {{.Verdict}} {{printf "%.0f%%" (mul .Confidence 100)}}</h3>
<p class="meta">{{.Asset}} · {{.Module}}</p>
<p>{{.Description}}</p>
{{$attack := ""}}{{$reasoning := ""}}{{$conf := ""}}
{{range .Evidence}}{{if eq .Kind "attack"}}{{$attack = .Content}}{{end}}{{if eq .Kind "reasoning"}}{{$reasoning = $reasoning .Content "\n"}}{{end}}{{if eq .Kind "confidence"}}{{$conf = .Content}}{{end}}{{end}}
{{if $attack}}
<div class="ribbon">Attack path — authorised testing only, derived from this scan's evidence</div>
<ol>{{range $line := splitList "\n" $attack}}{{if $line}}<li>{{$line}}</li>{{end}}{{end}}</ol>
{{end}}
{{if $reasoning}}<p class="meta">Reasoning: {{$reasoning}}</p>{{end}}
{{if $conf}}<p class="meta">{{$conf}}</p>{{end}}
<p class="rem">Fix: {{.Remediation}}</p>
{{end}}

<h2>Methodology</h2>
<p class="meta">Every candidate passed verification before reaching this report: baseline diffing with the target's measured noise masked, soft-404 suppression, WAF honesty (blocked probes are reported as filtered, never as proof), re-send reproducibility, and calibrated confidence. Adaptive probing profiled the target's filtering behavior and adjusted payloads accordingly. Suspected findings await manual confirmation; inconclusive means the target answered inconsistently.</p>
</body></html>`

func renderHTML(d *Data) ([]byte, error) {
	funcs := template.FuncMap{
		"mul":       func(a, b float64) float64 { return a * b },
		"splitList": func(s, sep string) []string { return strings.Split(s, sep) },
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
