package orchestrator

// Target text in the case file. The planner tells sections and rows apart by
// line breaks, so a recorded value must never bring its own, nor characters
// that the console does not show.

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// oneLine folds s onto a single line and drops invisible characters.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\u2028' || r == '\u2029' || unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r): // zero-width, direction overrides, tags
			return -1
		}
		return r
	}, s))
}

// oneLineAll applies oneLine to every item.
func oneLineAll(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = oneLine(s)
	}
	return out
}

// truncateNote shortens an operator's note but keeps its line breaks. Later
// lines are indented, so they stay inside the note's own row.
func truncateNote(s string, n int) string {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n"), "\n") {
		lines = append(lines, oneLine(l))
	}
	return cutTo(strings.Join(lines, "\n      "), n)
}

// cutTo shortens s to about n bytes without splitting a character.
func cutTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	end := max(n-1, 0)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}
