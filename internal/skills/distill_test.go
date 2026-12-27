package skills

// Skill distillation tests (Phase 5.1): a finished campaign's
// learnings render as a loadable pack; the distilled directory supersedes
// the shipped one on name conflicts; the pack is deterministic per target.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func distillFixture() CampaignLearnings {
	return CampaignLearnings{
		Target: "https://App.Example", Host: "app.example",
		At:   time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC),
		Tags: []string{"injection", "auth"},
		Capabilities: []string{
			"member_session can read https://app.example/orders (evidence: finding f-1)",
		},
		Findings: []string{
			"Admin token disclosed — https://app.example/admin [verified]",
		},
		DeadEnds: []string{
			"prove sqli on login — approach: union dump (findings=0)",
		},
	}
}

func TestRenderDistilledShape(t *testing.T) {
	name, md := RenderDistilled(distillFixture())
	if name != "campaign-app-example-2026-12-27" {
		t.Fatalf("pack name = %q", name)
	}
	for _, want := range []string{
		"name: campaign-app-example-2026-12-27",
		"tags: [app.example, campaign, auth, injection]",
		"## Proven powers", "member_session can read",
		"## Findings", "Admin token disclosed", "[verified]",
		"## Dead ends", "union dump",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("pack missing %q:\n%s", want, md)
		}
	}
	// Deterministic: same learnings, same pack.
	name2, md2 := RenderDistilled(distillFixture())
	if name2 != name || md2 != md {
		t.Fatal("rendering is not deterministic")
	}
}

func TestRenderDistilledEmpty(t *testing.T) {
	_, md := RenderDistilled(CampaignLearnings{Target: "https://x.example", Host: "x.example"})
	if !strings.Contains(md, "Nothing durable was learned") {
		t.Fatalf("empty learnings rendered a body: %s", md)
	}
}

// TestWriteAndLoadRoundTrip is the Phase 5.1 loop: the distilled pack is
// written into its own directory and a LoadDirs over the shipped +
// distilled directories returns it - and a distilled pack with the same
// NAME as a shipped one supersedes it.
func TestWriteAndLoadRoundTrip(t *testing.T) {
	shipped := t.TempDir()
	distilled := t.TempDir()
	// A shipped pack with a common name.
	if err := os.WriteFile(filepath.Join(shipped, "campaign-app-example-2026-12-27.md"),
		[]byte("---\nname: campaign-app-example-2026-12-27\ntags: [old]\n---\nOLD SHIPPED BODY"), 0o600); err != nil {
		t.Fatal(err)
	}

	path, err := WriteDistilled(distilled, distillFixture())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(path), "campaign-app-example-") {
		t.Fatalf("written pack name: %s", path)
	}

	// The round trip: the two-dir loader returns the distilled pack (the
	// later dir wins), and load_skill's Get path finds it by name.
	store, err := LoadDirs(shipped, distilled)
	if err != nil {
		t.Fatal(err)
	}
	sk, ok := store.Get("campaign-app-example-2026-12-27")
	if !ok {
		t.Fatal("distilled pack not found by name")
	}
	if strings.Contains(sk.Body, "OLD SHIPPED BODY") {
		t.Fatalf("the shipped pack superseded the distilled one: %s", sk.Body)
	}
	if !strings.Contains(sk.Body, "member_session can read") {
		t.Fatalf("distilled body malformed: %s", sk.Body)
	}
	// Retrieval: the tags score for a relevant query.
	if hits := store.Relevant("injection auth app.example", 1); len(hits) == 0 ||
		!strings.EqualFold(hits[0].Name, "campaign-app-example-2026-12-27") {
		t.Fatalf("retrieval missed the distilled pack: %+v", hits)
	}
}

func TestDistillNameNormalizes(t *testing.T) {
	cases := []struct{ target, want string }{
		{"https://App.Example:8443/x", "campaign-app-example-"},
		{"http://10.0.0.9:8080", "campaign-10-0-0-9-"},
	}
	for _, c := range cases {
		got := DistillName(c.target, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
		if !strings.HasPrefix(got, c.want) || !strings.HasSuffix(got, "2026-01-02") {
			t.Errorf("DistillName(%q) = %q, want prefix %q + date", c.target, got, c.want)
		}
	}
}
