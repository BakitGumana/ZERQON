package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

func seed(t *testing.T) *storage.Store {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	res := &core.ScanResult{ID: "scan-1", Target: "https://demo.test", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f1", ScanID: "scan-1", Title: "Exposed /.env", Severity: core.SevCritical,
		Verdict: core.VerdictVulnerable, Confidence: 0.77, Asset: "https://demo.test/.env",
		Module: "exposed_files", Description: "Secrets exposed.", Remediation: "Remove the file.",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "f2", ScanID: "scan-1", Title: "CSP missing", Severity: core.SevMedium,
		Verdict: core.VerdictVulnerable, Confidence: 0.95, Module: "headers",
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRenderAllFormats(t *testing.T) {
	st := seed(t)
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"html", "json", "markdown", "sarif"} {
		out, err := Render(d, format)
		if err != nil {
			t.Errorf("%s: %v", format, err)
			continue
		}
		if len(out) < 50 {
			t.Errorf("%s: suspiciously short output", format)
		}
		if format == "html" && !strings.Contains(string(out), "Exposed /.env") {
			t.Errorf("html missing finding title")
		}
		if format == "sarif" {
			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Errorf("sarif not valid JSON: %v", err)
			}
			if doc["version"] != "2.1.0" {
				t.Errorf("sarif version wrong")
			}
		}
	}
	if _, err := Render(d, "yaml"); err == nil {
		t.Error("unknown format must error")
	}
}

func TestBuildMissingScan(t *testing.T) {
	st := seed(t)
	if _, err := Build(st, "nope"); err == nil {
		t.Error("expected error for missing scan")
	}
}
