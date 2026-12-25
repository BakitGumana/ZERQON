package report

// The DOCX renderer: a valid OOXML zip with the report's sections - and
// the AI narrative only ever rendered inside its AI-GENERATED label, with
// suspected verdicts untouched in the findings table.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func docxData() *Data {
	narr := &core.AINarrative{
		ScanID:           "scan-d1",
		ExecutiveSummary: "The login flow concentrates two injection classes.",
		KeyObservations: []core.NarrativePoint{
			{Title: "One flow, two injection classes", Detail: "Reflected script and SQL metacharacters both echo."},
		},
		RecommendedActions: []string{"Retest with a session cookie", "Add output encoding"},
		RiskStory:          "Chained, the findings move from session theft to data access.",
		Model:              "test-model",
		PromptVersion:      core.NarrativePromptVersion,
	}
	return &Data{
		Scan:      &storage.ScanRow{ID: "scan-d1", Target: "https://lab.local", Mode: "safe", Status: "completed"},
		Counts:    map[string]int{"high": 2, "verdict:vulnerable": 1, "verdict:suspected": 1},
		Narrative: narr,
		Findings: []storage.Finding{
			{Finding: core.Finding{ID: "f1", ScanID: "scan-d1", Title: "Verified XSS", Severity: core.SevHigh, Verdict: core.VerdictVulnerable, Asset: "https://lab.local/search", Module: "xss"}},
			{Finding: core.Finding{ID: "f2", ScanID: "scan-d1", Title: "SQLi suspected", Severity: core.SevHigh, Verdict: core.VerdictSuspected, Asset: "https://lab.local/login", Module: "chat"}},
		},
		Now: "2026-12-25 12:00",
	}
}

func TestRenderDOCXIsValidZipWithContent(t *testing.T) {
	out, err := RenderDOCX(docxData())
	if err != nil {
		t.Fatalf("RenderDOCX: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("output is not a zip: %v", err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		parts[f.Name] = string(b)
	}
	for _, want := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/_rels/document.xml.rels"} {
		if _, ok := parts[want]; !ok {
			t.Fatalf("missing part %s (have: %v)", want, partNames(zr))
		}
	}
	doc := parts["word/document.xml"]
	for _, want := range []string{
		"Scan report - https://lab.local",
		"Executive summary", "Risk score: 0/100",
		"AI narrative (advisory second opinion)", "AI-GENERATED", "test-model",
		"One flow, two injection classes", "Retest with a session cookie",
		"Findings", "Verified XSS", "SQLi suspected", "suspected", "vulnerable", "chat",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("document.xml missing %q", want)
		}
	}
	// XML discipline: the escaped ampersand never breaks the document.
	d := docxData()
	d.Findings[0].Title = "A & B <test>"
	out, err = RenderDOCX(d)
	if err != nil {
		t.Fatalf("RenderDOCX special chars: %v", err)
	}
	zr, err = zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !strings.Contains(string(b), "A &amp; B &lt;test&gt;") {
			t.Fatal("XML escaping broken")
		}
	}
}

func TestRenderDOCXWithoutNarrativeIsClean(t *testing.T) {
	d := docxData()
	d.Narrative = nil
	out, err := RenderDOCX(d)
	if err != nil {
		t.Fatalf("RenderDOCX: %v", err)
	}
	if bytes.Contains(out, []byte("AI narrative")) {
		t.Fatal("no narrative generated - the section must not exist")
	}
}

func TestRenderDispatchesDocx(t *testing.T) {
	out, err := Render(docxData(), "docx")
	if err != nil {
		t.Fatalf("Render docx: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal("docx dispatch produced a non-zip")
	}
	if _, err := Render(docxData(), "docxx"); err == nil {
		t.Fatal("unknown format accepted")
	}
	_ = zr
}

// ---- helpers ------------------------------------------------------------

func partNames(zr *zip.Reader) []string {
	var out []string
	for _, f := range zr.File {
		out = append(out, f.Name)
	}
	return out
}

func TestNarrativeInMarkdownAndHTML(t *testing.T) {
	d := docxData()
	md, err := Render(d, "md")
	if err != nil {
		t.Fatalf("md: %v", err)
	}
	for _, want := range []string{"AI narrative (advisory second opinion)", "test-model", "Key observations", "Recommended actions"} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
	// The narrative never upgrades a suspected finding: the md body keeps
	// the engine's verdict line for the suspected row.
	if !strings.Contains(strings.ToLower(string(md)), "suspected") {
		t.Fatal("markdown lost the suspected verdict")
	}
	html, err := Render(d, "html")
	if err != nil {
		t.Fatalf("html: %v", err)
	}
	for _, want := range []string{"AI-GENERATED", "ai-box", "One flow, two injection classes"} {
		if !strings.Contains(string(html), want) {
			t.Fatalf("html missing %q", want)
		}
	}
	// JSON carries the narrative for programmatic consumers.
	jout, err := Render(d, "json")
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	var parsed struct {
		Narrative *core.AINarrative `json:"narrative"`
	}
	if err := json.Unmarshal(jout, &parsed); err != nil || parsed.Narrative == nil {
		t.Fatalf("json narrative: %v (%s)", err, jout[:min(200, len(jout))])
	}
	// Without a narrative, nothing is invented.
	d.Narrative = nil
	md, _ = Render(d, "md")
	if strings.Contains(string(md), "AI narrative") {
		t.Fatal("narrative section rendered without a narrative")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
