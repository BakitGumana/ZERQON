package detection

import (
	"regexp"
	"strings"
	"time"

	"github.com/sergi/go-diff/diffmatchpatch"
)

// Similarity returns a 0..1 similarity ratio between two (already
// normalized) response bodies. It computes two lenses - raw markup
// (char diff + word Jaccard) and text-only (tags stripped) - and returns
// the weaker one: genuinely different content must be low under BOTH
// lenses, while soft-404 duplicates score ≈1 under both.
func Similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if a == "" || b == "" {
		return 0
	}
	raw := (charRatio(a, b) + wordJaccard(a, b)) / 2
	ta, tb := stripTags(a), stripTags(b)
	if ta == "" || tb == "" {
		return raw
	}
	text := (charRatio(ta, tb) + wordJaccard(ta, tb)) / 2
	if text < raw {
		return text
	}
	return raw
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

// stripTags removes HTML/XML markup so page text compares without
// structural boilerplate dominating the ratio.
func stripTags(s string) string {
	s = tagRe.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}

// charRatio is the difflib-style ratio: 2*matched / (lenA + lenB).
func charRatio(a, b string) float64 {
	dmp := diffmatchpatch.New()
	diffs := dmp.DiffMain(a, b, false)
	var common, deleted, inserted int
	for _, d := range diffs {
		n := len([]rune(d.Text))
		switch d.Type {
		case diffmatchpatch.DiffEqual:
			common += n
		case diffmatchpatch.DiffDelete:
			deleted += n
		case diffmatchpatch.DiffInsert:
			inserted += n
		}
	}
	lenA := common + deleted
	lenB := common + inserted
	if lenA+lenB == 0 {
		return 1
	}
	return float64(2*common) / float64(lenA+lenB)
}

// wordJaccard is the word-level set overlap: |A∩B| / |A∪B|.
func wordJaccard(a, b string) float64 {
	setA := wordSet(a)
	setB := wordSet(b)
	if len(setA) == 0 && len(setB) == 0 {
		return 1
	}
	inter := 0
	for w := range setA {
		if setB[w] {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	start := -1
	for i, r := range s {
		isWord := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if isWord && start < 0 {
			start = i
		} else if !isWord && start >= 0 {
			out[strings.ToLower(s[start:i])] = true
			start = -1
		}
	}
	if start >= 0 {
		out[strings.ToLower(s[start:])] = true
	}
	return out
}

// UnifiedDiff renders a compact +/- diff for evidence display.
func UnifiedDiff(baseline, payload string) string {
	dmp := diffmatchpatch.New()
	dmp.DiffTimeout = time.Second
	diffs := dmp.DiffMain(baseline, payload, true)
	var sb strings.Builder
	for _, d := range diffs {
		text := d.Text
		if d.Type == diffmatchpatch.DiffEqual {
			lines := splitKeep(text)
			for i, l := range lines {
				if i < 3 || i >= len(lines)-3 { // show only edges of unchanged blocks
					sb.WriteString("  " + l + "\n")
				} else if i == 3 {
					sb.WriteString("  ...\n")
				}
			}
		} else if d.Type == diffmatchpatch.DiffDelete {
			for _, l := range splitKeep(text) {
				sb.WriteString("- " + l + "\n")
			}
		} else {
			for _, l := range splitKeep(text) {
				sb.WriteString("+ " + l + "\n")
			}
		}
	}
	return sb.String()
}

func splitKeep(s string) []string {
	parts := strings.SplitAfter(s, "\n")
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, strings.TrimRight(p, "\n"))
		}
	}
	return out
}
