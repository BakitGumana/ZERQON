package skills

// The shipped packs must always parse: a broken front matter or an empty
// body would silently shrink the model's catalog (Load skips nothing — it
// fails, so CI catches it here).

import (
	"testing"
)

func TestShippedPacksParse(t *testing.T) {
	const shippedDir = "../../templates/skills"
	s, err := Load(shippedDir)
	if err != nil {
		t.Fatalf("shipped packs failed to load: %v", err)
	}
	if got := s.Count(); got < 14 {
		t.Fatalf("shipped packs = %d, want at least 14 (6 original + 8 governance packs)", got)
	}
	// The governance packs (E) must be present by name.
	for _, name := range []string{
		"api-recon", "nuclei-scan", "codeaudit", "api-security",
		"patch-diff", "finding-evidence", "subdomain-recon",
		"content-discovery", "ghidra",
	} {
		sk, ok := s.Get(name)
		if !ok {
			t.Errorf("pack %q missing from the shipped set", name)
			continue
		}
		if len(sk.Body) < 500 {
			t.Errorf("pack %q is suspiciously short (%d chars)", name, len(sk.Body))
		}
		if len(sk.Tags) == 0 {
			t.Errorf("pack %q carries no retrieval tags", name)
		}
	}
}
