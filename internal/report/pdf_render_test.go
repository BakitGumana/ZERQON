package report

import (
	"bytes"
	"testing"

	"github.com/BakitGumana/zerqon/internal/modules/vuln"
)

func TestRenderPDFMakesAPDF(t *testing.T) {
	if _, ok := vuln.BrowserPath(); !ok {
		t.Skip("no Chrome or Edge installed")
	}
	out, err := RenderPDF([]byte("<!doctype html><html><body><h1>Report</h1></body></html>"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out, []byte("%PDF-")) {
		t.Fatalf("not a PDF: %q", out[:min(len(out), 20)])
	}
}
