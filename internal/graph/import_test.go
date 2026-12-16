package graph

// Corpus import: canonicalization parity with in-campaign observations,
// dry-run previews that never write, dedupe by the store's dedup key (never
// string equality), and containment.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func corpusLines(lines ...string) []string { return lines }

func TestImportCorpusDryRun(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())

	lines := corpusLines(
		"# scope notes",
		"",
		"app.example.com",
		"sub.app.example.com",
		"https://app.example.com:8443/admin/users",
		"not a host at all",
	)
	report, err := svc.ImportCorpus(ctx, lines, CorpusOptions{CompanyID: "co-1", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !report.DryRun || report.Total != 4 || report.Invalid != 1 {
		t.Fatalf("report: %+v", report)
	}
	if report.Created != 3 {
		t.Fatalf("created = %d, want 3 (app, sub, endpoint chain): %+v", report.Created, report)
	}

	// The dry run never wrote.
	assets, err := svc.Assets(ctx, "co-1")
	if err != nil || len(assets) != 0 {
		t.Fatalf("dry run wrote %d assets: %v", len(assets), err)
	}

	// A real import, then the preview sees the same corpus as duplicates
	// (batch-internal and against the store).
	if _, err := svc.ImportCorpus(ctx, lines, CorpusOptions{TaskID: "task-1", CompanyID: "co-1"}); err != nil {
		t.Fatal(err)
	}
	report2, err := svc.ImportCorpus(ctx, lines, CorpusOptions{CompanyID: "co-1", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if report2.Created != 0 || report2.Duplicate != 3 {
		t.Fatalf("second preview: %+v", report2)
	}
}

func TestImportCorpusWritesCanonicalAssets(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())

	report, err := svc.ImportCorpus(ctx,
		corpusLines("https://api.EXAMPLE.com/v1/users", "https://api.example.com/v1/users"),
		CorpusOptions{TaskID: "task-1", CompanyID: "co-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Case differences collapse through the same canonicalization a worker's
	// observation goes through: the second line is a duplicate.
	if report.Created != 1 || report.Duplicate != 1 {
		t.Fatalf("report: %+v", report)
	}
	assets, err := svc.Assets(ctx, "co-1")
	if err != nil {
		t.Fatal(err)
	}
	// Endpoint + app + subdomain/root chain.
	var endpoint *core.GraphAsset
	for i := range assets {
		if assets[i].Kind == core.AssetEndpoint {
			endpoint = &assets[i]
		}
	}
	if endpoint == nil || endpoint.Key != "https://api.example.com/v1/users" {
		t.Fatalf("endpoint not canonical: %+v", assets)
	}

	// The written asset is indistinguishable from an in-campaign observation.
	observed, _, err := svc.Observe(ctx, "task-1", "co-1", "https://api.example.com/v1/users")
	if err != nil || observed.ID != endpoint.ID {
		t.Fatalf("import and observe disagree: %v %s vs %s", err, observed.ID, endpoint.ID)
	}
}

func TestImportCorpusContainment(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())

	report, err := svc.ImportCorpus(ctx, corpusLines(
		"app.example.com",
		"sub.app.example.com",
		"evil.example.org",
		"10.0.0.7",
	), CorpusOptions{CompanyID: "co-1", Contain: []string{"example.com"}, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.Created != 2 || report.Contained != 2 {
		t.Fatalf("report: %+v", report)
	}
	for _, row := range report.Lines {
		switch row.State {
		case CorpusContained:
			if !strings.Contains(row.Reason, "example.com") {
				t.Fatalf("containment reason: %+v", row)
			}
		case CorpusCreated:
			if !strings.HasSuffix(row.Key, "example.com") && row.Kind != string(core.AssetEndpoint) &&
				row.Kind != string(core.AssetSubdomain) {
				t.Fatalf("kept an out-of-scope asset: %+v", row)
			}
		}
	}
	// A leading wildcard is accepted shorthand.
	report2, err := svc.ImportCorpus(ctx, corpusLines("app.example.com"),
		CorpusOptions{CompanyID: "co-1", Contain: []string{"*.example.com"}, DryRun: true})
	if err != nil || report2.Contained != 0 {
		t.Fatalf("wildcard containment: %+v %v", report2, err)
	}
}

func TestParseCorpusText(t *testing.T) {
	got := ParseCorpusText("# header\r\n\r\n  app.example.com  \nhttps://x.example/\n#tail")
	if len(got) != 2 || got[0] != "app.example.com" || got[1] != "https://x.example/" {
		t.Fatalf("parse: %#v", got)
	}
}
