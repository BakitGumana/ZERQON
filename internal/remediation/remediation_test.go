package remediation

import (
	"strings"
	"testing"
)

// The guarantee: Resolve never returns an empty text, and the source label
// is one of the four known tiers.
func TestResolveNeverEmpty(t *testing.T) {
	cases := []struct {
		module, title, cwe, asset string
		wantSource                string
	}{
		{"sqli", "SQL injection in search", "cwe-89", "https://t.example/search", SourceCatalog},
		{"nuclei", "XSS (reflected)", "", "https://t.example/", SourceCatalog},
		{"v2-worker-ab12", "weird custom misconfiguration", "", "https://t.example/x", SourceGeneric},
		{"httpx", "", "", "", SourceGeneric},
		{"", "", "cwe-79", "https://t.example", SourceCatalog},
	}
	for _, c := range cases {
		text, source := Resolve(c.module, c.title, c.cwe, c.asset)
		if strings.TrimSpace(text) == "" {
			t.Errorf("Resolve(%q,%q,%q,%q) = empty text", c.module, c.title, c.cwe, c.asset)
		}
		if source != c.wantSource {
			t.Errorf("Resolve(%q,%q,%q,%q) source = %q, want %q", c.module, c.title, c.cwe, c.asset, source, c.wantSource)
		}
	}
}

func TestResolveCatalogNamesAsset(t *testing.T) {
	text, source := Resolve("sqli", "SQL injection", "cwe-89", "https://t.example/search")
	if source != SourceCatalog {
		t.Fatalf("source = %q", source)
	}
	if !strings.Contains(text, "https://t.example/search") {
		t.Fatalf("catalog text does not name the asset: %q", text)
	}
	// no asset: the placeholder must not leak
	text, _ = Resolve("sqli", "SQL injection", "cwe-89", "")
	if strings.Contains(text, "{ASSET}") || strings.Contains(text, "the affected asset.") == false && !strings.Contains(text, "asset") {
		t.Fatalf("asset placeholder leaked or missing: %q", text)
	}
}

// ResolveFor never overwrites tool/AI text, labels unlabeled text, and
// fills empty ones.
func TestResolveFor(t *testing.T) {
	// existing + labeled: untouched
	text, src := ResolveFor("remove the file", SourceTool, "exposed_files", "t", "", "a")
	if text != "remove the file" || src != SourceTool {
		t.Fatalf("labeled text overwritten: %q %q", text, src)
	}
	// existing without a label: agent modules label as ai
	_, src = ResolveFor("ask the model", "", "v2-worker-ab12", "t", "", "a")
	if src != SourceAI {
		t.Fatalf("agent module source = %q, want ai", src)
	}
	// existing without a label: scanner modules label as tool
	_, src = ResolveFor("remove the file", "", "exposed_files", "t", "", "a")
	if src != SourceTool {
		t.Fatalf("tool module source = %q, want tool", src)
	}
	// empty: falls through to the catalog
	text, src = ResolveFor("", "", "sqli", "SQL injection", "cwe-89", "https://t.example")
	if text == "" || src != SourceCatalog {
		t.Fatalf("empty fill = %q %q", text, src)
	}
}

func TestIsAgentModule(t *testing.T) {
	for _, m := range []string{"v2-worker-ab12", "exploiter", "V2-Worker-xy"} {
		if !IsAgentModule(m) {
			t.Errorf("IsAgentModule(%q) = false", m)
		}
	}
	for _, m := range []string{"nuclei", "httpx", "scraper_exposure", "sqli"} {
		if IsAgentModule(m) {
			t.Errorf("IsAgentModule(%q) = true", m)
		}
	}
}
