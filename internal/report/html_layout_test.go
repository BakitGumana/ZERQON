package report

import (
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/storage"
)

func TestHTMLReportColorsEverySeverity(t *testing.T) {
	d := &Data{Scan: &storage.ScanRow{ID: "s", Target: "https://t.example"}, Counts: map[string]int{"critical": 7}}
	for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo} {
		f := storage.Finding{Finding: core.Finding{ID: string(sev), Title: "t-" + string(sev), Severity: sev}}
		// Reasoning evidence used to fail the whole template.
		f.EvidenceRows = []core.Evidence{{Kind: "reasoning", Content: "first"}, {Kind: "reasoning", Content: "second"}}
		f.Evidence = f.EvidenceRows
		d.Findings = append(d.Findings, f)
	}
	out, err := Render(d, "html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(out)
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		for _, want := range []string{"." + sev + " { --sev:var(--" + sev + ")", `class="finding ` + sev + `"`, `class="chip ` + sev + `"`} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: html missing %q", sev, want)
			}
		}
	}
	for _, want := range []string{"@media print", "<b>7</b>Critical", "second"} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "Kill chain") {
		t.Error("an empty kill chain heading is printed")
	}
}

func TestHTMLReportRendersAttackChain(t *testing.T) {
	d := &Data{
		Scan:   &storage.ScanRow{ID: "s", Target: "https://t.example"},
		Counts: map[string]int{},
		Chain: &core.AIChain{
			ScanID: "s", Model: "chain-model", Paths: []core.AIChainPath{{
				Title: "Listing to takeover", Impact: "full admin access",
				Steps: []core.AIChainStep{
					{Finding: "Directory listing exposes an admin endpoint", Action: "locate it"},
					{Finding: "Admin endpoint has no access check", Action: "call it"},
				},
			}},
		},
	}
	out, err := Render(d, "html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(out)
	for _, want := range []string{"Attack chains (advisory)", "Listing to takeover", "full admin access", "Admin endpoint has no access check", "AI-GENERATED"} {
		if !strings.Contains(html, want) {
			t.Errorf("chain section missing %q", want)
		}
	}
	// An empty chain renders no section.
	d.Chain.Paths = nil
	out2, _ := Render(d, "html")
	if strings.Contains(string(out2), "Attack chains") {
		t.Error("an empty chain must not render a section")
	}
}
