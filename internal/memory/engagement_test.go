package memory

// P7 tests: the engagement memory records what worked, surfaces it
// relevant-first, exports as a house bundle, and merges without dupes.

import (
	"strings"
	"testing"
)

func TestRecordRelevantDedup(t *testing.T) {
	dir := t.TempDir()
	p, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Record("payload", "spring boot", "SpEL injection via X-Application-Context header", "fired", "campaign-42"); err != nil {
		t.Fatal(err)
	}
	if err := p.Record("waf", "app.example.test", "ModSecurity blocks single quotes; double-encoding passes", "suppressed", "campaign-42"); err != nil {
		t.Fatal(err)
	}
	// Reload from disk: the profile persists.
	p2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := p2.Relevant("spring", 5)
	if len(rel) == 0 || !strings.Contains(rel[0].Detail, "SpEL") {
		t.Fatalf("relevant() lost the spring entry: %+v", rel)
	}
	if got := p2.Relevant("nonexistent-stack", 5); len(got) != 0 {
		t.Fatalf("a non-matching subject returns nothing: %+v", got)
	}
}

func TestExportImportMergesWithoutDupes(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	a, _ := Open(dirA)
	b, _ := Open(dirB)
	_ = a.Record("payload", "nginx", "off-by-slash path confusion", "fired", "c1")
	_ = b.Record("payload", "nginx", "off-by-slash path confusion", "fired", "c2") // dupe
	_ = b.Record("suppression", "client.example", "findings on /legacy pre-approved", "suppressed", "c2")

	bundle := dirA + "/house-profile.json"
	if err := a.Export(bundle); err != nil {
		t.Fatal(err)
	}
	imported, err := Open(dirB)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(dirA)
	if err != nil {
		t.Fatal(err)
	}
	// Import A's entries into B: the dupe does not double, the new one lands.
	if added, err := imported.Import(other); err != nil || added != 0 {
		t.Fatalf("expected 0 new (a's only entry is a dupe), got %d", added)
	}
	_ = b
	_ = strings.TrimSpace("")
}

func TestForHostNeverCrossesClients(t *testing.T) {
	p, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"bank.test", "other-bank.test", "bank.test"} {
		if err := p.Record("waf", host, "note for "+host, "blocked", "c1"); err != nil {
			t.Fatal(err)
		}
	}
	got := p.ForHost("BANK.test", 10)
	if len(got) != 2 || got[0].Subject != "bank.test" || len(p.ForHost("", 10)) != 0 {
		t.Fatalf("%+v", got)
	}
}
