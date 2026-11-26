package hammer

// Built-in wordlists (v4.5): themed starter lists embedded in the binary
// and seeded into the operator's drop-in folder on first use. The folder
// is the placeholder — dropping any .txt file there (one word per line,
// # comments allowed) makes it available to the console picker and to
// `zerqon hammer -w name.txt` from any working directory. Seed never
// overwrites: an operator's edited list wins over the embedded copy.

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed wordlist-data/*.txt
var wordlistFS embed.FS

// DropDirREADME is written into the drop folder once: the placeholder that
// tells the next operator (or future-you) what this directory is for.
const DropDirREADME = `ZERQON HAMMER — wordlist drop folder
=====================================

Drop any .txt file here (one word per line, lines starting with # are
comments) and it shows up in the console's Hammer screen and works with:

    zerqon hammer -u https://target/FUZZ -w yourlist.txt

The files already here are built-in starter lists (recreate any of them
by deleting the file — it is restored on the next launch).
`

// WordlistDir is the operator wordlist drop folder (uploads land here,
// CLI -w resolves here). ZERQON_WORDLIST_DIR overrides the location
// (tests, portable installs).
func WordlistDir() string {
	if p := os.Getenv("ZERQON_WORDLIST_DIR"); p != "" {
		_ = os.MkdirAll(p, 0o755)
		return p
	}
	if dir, err := os.UserConfigDir(); err == nil {
		p := filepath.Join(dir, "zerqon", "wordlists")
		_ = os.MkdirAll(p, 0o755)
		return p
	}
	_ = os.MkdirAll("wordlists", 0o755)
	return "wordlists"
}

// DefaultWordlist is one embedded starter list.
type DefaultWordlist struct {
	Name  string
	Words int
}

// DefaultWordlists lists the embedded starter wordlists (sorted by name).
func DefaultWordlists() []DefaultWordlist {
	entries, err := wordlistFS.ReadDir("wordlist-data")
	if err != nil {
		return nil
	}
	var out []DefaultWordlist
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		data, rerr := wordlistFS.ReadFile("wordlist-data/" + e.Name())
		if rerr != nil {
			continue
		}
		out = append(out, DefaultWordlist{
			Name:  e.Name(),
			Words: CountWords(string(data)),
		})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Name < out[k].Name })
	return out
}

// SeedDefaults copies any embedded starter list missing from the drop
// folder (never overwriting) and drops the README placeholder. Returns
// the names written. Best-effort by design — a read-only folder must not
// break launching a job.
func SeedDefaults() []string {
	dir := WordlistDir()
	var seeded []string
	readmePath := filepath.Join(dir, "README.md")
	if _, err := os.Stat(readmePath); os.IsNotExist(err) {
		if err := os.WriteFile(readmePath, []byte(DropDirREADME), 0o644); err == nil {
			seeded = append(seeded, "README.md")
		}
	}
	for _, def := range DefaultWordlists() {
		dst := filepath.Join(dir, def.Name)
		if _, err := os.Stat(dst); err == nil {
			continue // operator's copy wins — never overwrite
		}
		data, err := wordlistFS.ReadFile("wordlist-data/" + def.Name)
		if err != nil {
			continue
		}
		if err := os.WriteFile(dst, data, 0o644); err == nil {
			seeded = append(seeded, def.Name)
		}
	}
	return seeded
}

// CountWords counts usable words: non-empty, non-comment lines.
func CountWords(data string) int {
	n := 0
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			n++
		}
	}
	return n
}

// ReadWordlistFile loads one word-per-line wordlist. Bare names resolve
// against the drop folder (so `-w admin-panels.txt` works from any
// directory); a missing file error points at the drop folder.
func ReadWordlistFile(path string) ([]string, error) {
	candidates := []string{path}
	if !filepath.IsAbs(path) && !strings.ContainsRune(path, filepath.Separator) && !strings.ContainsRune(path, '/') {
		candidates = append(candidates,
			filepath.Join(WordlistDir(), path),
			filepath.Join("wordlists", path), // repo checkout layout
		)
	}
	var lastErr error
	for _, c := range candidates {
		data, err := os.ReadFile(c)
		if err == nil {
			return parseWords(string(data)), nil
		}
		lastErr = err
	}
	if os.IsNotExist(lastErr) {
		return nil, fmt.Errorf("wordlist %q not found — drop it into %s or pass a full path", path, WordlistDir())
	}
	return nil, lastErr
}

// parseWords splits one-word-per-line content, trimming \r and skipping
// blanks and # comments.
func parseWords(data string) []string {
	var words []string
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	return words
}
