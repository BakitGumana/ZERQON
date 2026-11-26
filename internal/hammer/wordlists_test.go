package hammer

// Built-in wordlist tests: seeding the drop folder, the never-overwrite
// rule, bare-name resolution for -w, and the word counter.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeedDefaultsPopulatesDropFolder(t *testing.T) {
	t.Setenv("ZERQON_WORDLIST_DIR", filepath.Join(t.TempDir(), "drop"))

	seeded := SeedDefaults()
	if len(seeded) == 0 {
		t.Fatal("first seed wrote nothing")
	}
	defs := DefaultWordlists()
	if len(defs) < 15 {
		t.Fatalf("expected 15+ embedded starter lists, got %d", len(defs))
	}
	for _, def := range defs {
		if _, err := os.Stat(filepath.Join(WordlistDir(), def.Name)); err != nil {
			t.Errorf("starter %s not seeded: %v", def.Name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(WordlistDir(), "README.md")); err != nil {
		t.Error("drop-folder README placeholder missing")
	}
	// the seeded files must parse to the advertised count
	for _, def := range defs {
		words, err := ReadWordlistFile(def.Name)
		if err != nil {
			t.Fatalf("seeded %s unreadable: %v", def.Name, err)
		}
		if len(words) != def.Words {
			t.Errorf("%s: parsed %d words, embedded count says %d", def.Name, len(words), def.Words)
		}
	}
}

func TestSeedDefaultsNeverOverwrites(t *testing.T) {
	t.Setenv("ZERQON_WORDLIST_DIR", filepath.Join(t.TempDir(), "drop"))
	SeedDefaults()

	// the operator edits a starter list; a re-seed must respect that
	target := filepath.Join(WordlistDir(), "admin-panels.txt")
	if err := os.WriteFile(target, []byte("operator-edited-word\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := SeedDefaults()
	for _, s := range again {
		if s == "admin-panels.txt" {
			t.Fatal("re-seed overwrote an operator-edited list")
		}
	}
	words, err := ReadWordlistFile("admin-panels.txt")
	if err != nil || len(words) != 1 || words[0] != "operator-edited-word" {
		t.Fatalf("operator edit lost: %v %v", words, err)
	}
	// a deleted starter IS restored (the README promises this)
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	SeedDefaults()
	if _, err := os.Stat(target); err != nil {
		t.Fatal("deleted starter not restored on re-seed")
	}
}

func TestReadWordlistFileResolvesDropFolder(t *testing.T) {
	t.Setenv("ZERQON_WORDLIST_DIR", filepath.Join(t.TempDir(), "drop"))
	SeedDefaults()

	// bare name resolves from any working directory
	words, err := ReadWordlistFile("admin-panels.txt")
	if err != nil || len(words) == 0 {
		t.Fatalf("bare-name resolution failed: %d words, err %v", len(words), err)
	}
	if words[0] != "admin" {
		t.Fatalf("unexpected first word: %q", words[0])
	}
	// comments and blanks are skipped
	if _, err := ReadWordlistFile("README.md"); err == nil {
		t.Log("README.md is not a .txt list — resolution may still find it; that's fine")
	}
	// a missing name points at the drop folder
	_, err = ReadWordlistFile("no-such-list.txt")
	if err == nil || !strings.Contains(err.Error(), WordlistDir()) {
		t.Fatalf("missing-list error should mention the drop folder: %v", err)
	}
}

func TestCountWordsSkipsCommentsAndBlanks(t *testing.T) {
	got := CountWords("# header\n\nadmin\n\n# note\nbackup\n\n")
	if got != 2 {
		t.Fatalf("CountWords: %d (want 2)", got)
	}
}
