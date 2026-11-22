package report

// Phase 3: the advisory AI annotation must appear in Markdown/HTML/JSON as a
// clearly-labelled second opinion with provenance — and SARIF must carry
// only a small property bag, never model prose.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func seedAnalysis(t *testing.T) (*struct{ md, html, sarif string }, func()) {
	t.Helper()
	st := seed(t)
	if err := st.PutFindingAnalysis(&core.FindingAnalysis{
		FindingID:  "f1",
		Model:      "qwen3.5:4b",
		PromptVer:  core.AnalysisPromptVersion,
		Pass:       core.PassDefault,
		Assessment: core.AssessmentLikelyReal,
		Priority:   4,
		Confidence: 0.7,
		Why:        "the .env response contains a live-looking secret and no auth gate",
		NextChecks: []string{"rotate the exposed key", "check server logs for downloads"},
		ReportNote: "Confirmed exposed configuration file.",
		AnalyzedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	md, err := Render(d, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	html, err := Render(d, "html")
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := Render(d, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	out := &struct{ md, html, sarif string }{string(md), string(html), string(sarif)}
	return out, func() { st.Close() }
}

func TestMarkdownCarriesLabelledAISection(t *testing.T) {
	out, done := seedAnalysis(t)
	defer done()
	if !strings.Contains(out.md, "AI-assisted analysis") {
		t.Fatal("markdown missing the AI label")
	}
	if !strings.Contains(out.md, "local model qwen3.5:4b") {
		t.Fatal("markdown missing model provenance")
	}
	if !strings.Contains(out.md, "likely real") {
		t.Fatal("markdown missing assessment")
	}
	if !strings.Contains(out.md, "Priority:** 4/5") {
		t.Fatal("markdown missing priority")
	}
	if !strings.Contains(out.md, "rotate the exposed key") {
		t.Fatal("markdown missing next checks")
	}
	if !strings.Contains(out.md, "never changed a verdict") {
		t.Fatal("markdown missing the advisory disclaimer")
	}
}

func TestHTMLCarriesAIBox(t *testing.T) {
	out, done := seedAnalysis(t)
	defer done()
	for _, want := range []string{"AI-assisted analysis", "local model qwen3.5:4b", "rotate the exposed key", "never changed a verdict"} {
		if !strings.Contains(out.html, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestJSONCarriesAnalysisObject(t *testing.T) {
	st := seed(t)
	defer st.Close()
	if err := st.PutFindingAnalysis(&core.FindingAnalysis{
		FindingID: "f2", Model: "m", PromptVer: 1, Assessment: core.AssessmentNeedsHuman,
		Priority: 3, Confidence: 0.5, Why: "unstable target",
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Render(d, "json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Analyses map[string]struct {
			Assessment string `json:"assessment"`
			Model      string `json:"model"`
		} `json:"analyses"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json invalid: %v", err)
	}
	a, ok := doc.Analyses["f2"]
	if !ok || a.Assessment != "needs_manual" || a.Model != "m" {
		t.Fatalf("analysis missing from JSON: %+v", doc.Analyses)
	}
}

func TestSARIFUsesPropertyBagOnly(t *testing.T) {
	out, done := seedAnalysis(t)
	defer done()
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out.sarif), &doc); err != nil {
		t.Fatalf("sarif invalid: %v", err)
	}
	found := false
	for _, r := range doc.Runs[0].Results {
		if p := r.Properties; p != nil {
			if p["zerqon/aiAssessment"] == "likely_real" && p["zerqon/aiPriority"] == float64(4) {
				found = true
			}
			for k, v := range p {
				if s, isStr := v.(string); isStr && (strings.Contains(s, "secret") || strings.Contains(s, "rotate")) {
					t.Fatalf("model prose leaked into SARIF property %s: %s", k, s)
				}
			}
		}
	}
	if !found {
		t.Fatal("SARIF property bag missing the AI annotation")
	}
}

func TestReportWithoutAnalysisIsUnchanged(t *testing.T) {
	st := seed(t)
	defer st.Close()
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	md, err := Render(d, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(md), "AI-assisted analysis") {
		t.Fatal("no annotations must mean no AI sections")
	}
	sarif, err := Render(d, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sarif), "zerqon/aiAssessment") {
		t.Fatal("no annotations must mean no AI properties in SARIF")
	}
}
