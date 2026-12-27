package report

// Mutation ledger rendering (Phase 1.2): what the campaign changed on the
// target rides into the markdown, HTML and DOCX exports. SARIF stays
// findings-only - the ledger is operational history, not a code result.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func mutationReportData() *Data {
	return &Data{
		Scan: &storage.ScanRow{ID: "s-mut", Target: "https://app.example", Mode: "v2", Status: "completed"},
		Findings: []storage.Finding{{
			ID: "f1", Title: "SQL injection in item lookup", Severity: "high",
			Verdict: core.VerdictSuspected, Confidence: 0.8, Module: "v2-worker",
		}},
		Counts: map[string]int{"high": 1, "verdict:suspected": 1},
		Now:    "2026-12-27 12:00",
		Mutations: []core.MutationRecord{{
			ID: "m1", TaskID: "s-mut", IntentID: "intent-1", Host: "app.example",
			Tool: "sqli", Risk: "write", TrafficID: "tr-42", LeaseID: "app.example",
			ArgvSummary: "sqli sqlmap -u https://app.example/item?id=1 --batch",
			CreatedAt:   time.Date(2026, 12, 27, 10, 30, 2, 0, time.UTC),
		}},
	}
}

func TestMarkdownRendersMutationLedger(t *testing.T) {
	md := renderMarkdown(mutationReportData())
	for _, want := range []string{
		"## Mutations (state-changing calls)",
		"1 state-changing tool call(s)",
		"| app.example | sqli | write |",
		"sqli sqlmap -u https://app.example/item?id=1 --batch",
		"tr-42",
		"2026-12-27 10:30:02",
		"recorded by the policy boundary, not authored by the model",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	// No mutations = no section (v1-only scans render unchanged).
	plain := mutationReportData()
	plain.Mutations = nil
	if md := renderMarkdown(plain); strings.Contains(md, "## Mutations") {
		t.Errorf("mutation section rendered with an empty ledger:\n%s", md)
	}
}

func TestHTMLAndJSONRenderMutationLedger(t *testing.T) {
	d := mutationReportData()
	html, err := renderHTML(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Mutations (state-changing calls)",
		"app.example", "sqli", "tr-42", "state-changing tool call(s)",
	} {
		if !strings.Contains(string(html), want) {
			t.Errorf("html missing %q", want)
		}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mutations"`) || !strings.Contains(string(raw), `"traffic_id":"tr-42"`) {
		t.Errorf("json export lost the mutation ledger: %s", raw)
	}
	// DOCX carries the condensed ledger too (read document.xml out of the
	// zip - the raw bytes are deflate-compressed).
	docx, err := RenderDOCX(d)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	if err != nil {
		t.Fatal(err)
	}
	var docXML string
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			t.Fatal(oerr)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		docXML = string(raw)
	}
	if !strings.Contains(docXML, "Mutations (state-changing calls)") {
		t.Errorf("docx lost the mutation section: %q", docXML)
	}
	if !strings.Contains(docXML, "app.example") || !strings.Contains(docXML, "tr-42") {
		t.Errorf("docx mutation rows malformed: %q", docXML)
	}
}
