// Package report renders stored scans as HTML, JSON, Markdown, or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// Data is everything a renderer needs.
type Data struct {
	Scan     *storage.ScanRow
	Findings []storage.Finding
	Counts   map[string]int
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
	return &Data{Scan: scan, Findings: findings, Counts: counts}, nil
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
	fmt.Fprintf(&b, "- Scan ID: `%s`\n- Mode: %s\n- Status: %s\n", d.Scan.ID, d.Scan.Mode, d.Scan.Status)
	fmt.Fprintf(&b, "- Findings: %d\n\n", len(d.Findings))
	fmt.Fprintf(&b, "| Severity | Verdict | Confidence | Title |\n|---|---|---|---|\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "| %s | %s | %.0f%% | %s |\n", f.Severity, f.Verdict, f.Confidence*100, f.Title)
	}
	b.WriteString("\n## Details\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "\n### %s (%s, %.0f%%)\n\n", f.Title, f.Severity, f.Confidence*100)
		if f.Description != "" {
			b.WriteString(f.Description + "\n\n")
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "**Remediation:** %s\n", f.Remediation)
		}
	}
	return b.String()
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
 body { background:#0D120E; color:#EAEDEA; font-family: system-ui, sans-serif; margin: 0 auto; max-width: 900px; padding: 30px; }
 h1 { font-size: 20px; } h3 { margin-top: 24px; }
 .meta { color:#AAB4AB; font-size: 13px; }
 table { width: 100%; border-collapse: collapse; margin-top: 16px; }
 th { text-align:left; color:#AAB4AB; font-size: 11px; text-transform: uppercase; padding: 8px; border-bottom: 1px solid #2D352E; }
 td { padding: 10px 8px; border-bottom: 1px solid #2D352E; font-size: 13px; }
 .chip { padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; font-family: monospace; }
 .critical { background:#F47067; color:#160907; } .high { background:#F08D3E; color:#180f06; }
 .medium { background:#E3B341; color:#171204; } .low { background:#6CB6FF; color:#081019; }
 .info { background:transparent; color:#AAB4AB; border: 1px solid #2D352E; }
 .rem { color:#A2E0A9; font-size: 12px; }
</style></head><body>
<h1>Scan report — {{.Scan.Target}}</h1>
<p class="meta">ID {{.Scan.ID}} · mode {{.Scan.Mode}} · status {{.Scan.Status}} · {{len .Findings}} findings · generated {{.Now}}</p>
<table><tr><th>Severity</th><th>Verdict</th><th>Conf.</th><th>Finding</th></tr>
{{range .Findings}}
<tr>
  <td><span class="chip {{.Severity}}">{{.Severity}}</span></td>
  <td>{{.Verdict}}</td>
  <td>{{printf "%.0f%%" (mul .Confidence 100)}}</td>
  <td><b>{{.Title}}</b><br><span class="meta">{{.Description}}</span><br><span class="rem">Fix: {{.Remediation}}</span></td>
</tr>
{{end}}
</table></body></html>`

func renderHTML(d *Data) ([]byte, error) {
	funcs := template.FuncMap{
		"mul": func(a, b float64) float64 { return a * b },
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
