package evidence

// The remediation guarantee at the verifier: a report without a fix gets a
// non-empty, labeled one (catalog or generic); a report with one keeps it
// labeled; dedup never erases a good fix with an empty one.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/remediation"
)

func TestReportFillsEmptyRemediation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	v := NewVerifier(store, nil, nil)

	// Catalog tier: a known issue class.
	f, _, err := v.Report(ctx, &ReportSpec{
		TaskID: "t1", Module: "sqli", Title: "SQL injection in search",
		Severity: SevHigh, URL: "https://t.example/search",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(f.Remediation) == "" {
		t.Fatal("empty remediation did not resolve")
	}
	if f.RemediationSource != remediation.SourceCatalog {
		t.Fatalf("source = %q, want catalog", f.RemediationSource)
	}
	if !strings.Contains(f.Remediation, "https://t.example/search") {
		t.Fatalf("catalog text does not name the asset: %q", f.Remediation)
	}

	// Generic tier: an unknown class still gets an actionable fallback.
	f2, _, err := v.Report(ctx, &ReportSpec{
		TaskID: "t1", Module: "v2-worker-ab12", Title: "Extremely unusual misconfiguration",
		Severity: SevLow, URL: "https://t.example/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(f2.Remediation) == "" {
		t.Fatal("generic fallback missing")
	}
	if f2.RemediationSource != remediation.SourceGeneric {
		t.Fatalf("source = %q, want generic", f2.RemediationSource)
	}
}

func TestReportKeepsAuthoredRemediationLabeled(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	v := NewVerifier(store, nil, nil)

	// Tool-authored fix (a detecting module's text).
	f, _, err := v.Report(ctx, &ReportSpec{
		TaskID: "t1", Module: "exposed_files", Title: "Exposed .git directory",
		Remediation: "Remove the .git directory from the web root.",
		URL:         "https://t.example/.git/HEAD",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.Remediation != "Remove the .git directory from the web root." {
		t.Fatalf("tool fix overwritten: %q", f.Remediation)
	}
	if f.RemediationSource != remediation.SourceTool {
		t.Fatalf("source = %q, want tool", f.RemediationSource)
	}

	// AI-authored fix: the sink labels the source before reporting; here we
	// simulate that with an explicit source.
	f2, _, err := v.Report(ctx, &ReportSpec{
		TaskID: "t1", Module: "v2-worker-ab12", Title: "Debug endpoint exposed",
		Remediation: "Disable the debug endpoint in production.", RemediationSource: remediation.SourceAI,
		URL: "https://t.example/debug",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f2.RemediationSource != remediation.SourceAI {
		t.Fatalf("source = %q, want ai", f2.RemediationSource)
	}
}

// A later report of the same fingerprint without a fix must not erase the
// stored one.
func TestDedupKeepsGoodRemediation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	v := NewVerifier(store, nil, nil)

	spec := &ReportSpec{
		TaskID: "t1", Module: "sqli", Title: "SQL injection in search",
		Severity: SevHigh, URL: "https://t.example/search",
		Remediation: "Parameterize the query.", RemediationSource: remediation.SourceTool,
	}
	if _, _, err := v.Report(ctx, spec); err != nil {
		t.Fatal(err)
	}
	// Same fingerprint, this time the reporter has no fix.
	spec2 := &ReportSpec{
		TaskID: "t1", Module: "sqli", Title: "sql injection in search",
		Severity: SevHigh, URL: "https://t.example/search?q=2",
	}
	f, _, err := v.Report(ctx, spec2)
	if err != nil {
		t.Fatal(err)
	}
	if f.Remediation != "Parameterize the query." || f.RemediationSource != remediation.SourceTool {
		t.Fatalf("dedup lost the fix: %q %q", f.Remediation, f.RemediationSource)
	}
	// And the reverse order: empty first, authored second wins.
	store2 := NewMemoryStore()
	v2 := NewVerifier(store2, nil, nil)
	if _, _, err := v2.Report(ctx, spec2); err != nil {
		t.Fatal(err)
	}
	f3, _, err := v2.Report(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if f3.Remediation != "Parameterize the query." {
		t.Fatalf("authored fix lost to fallback: %q", f3.Remediation)
	}
}
