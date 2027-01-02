// Package cleantext marks the boundary between target-authored text and
// program/agent-authored text (inventory #9): a target cannot see the
// console, but it can WRITE - page text, header values, response bodies -
// and everything it wrote eventually lands in finding titles, descriptions,
// remediation fields, report narratives and distilled skill packs. Left
// raw, that text can carry invisible characters that spoof rendering, and
// instruction-shaped phrases that read as the agent's own conclusions or
// the operator's directives.
//
// The posture is marking, never mutation: quoted target text stays in the
// evidence verbatim (it IS the proof). What this package guarantees is that
// (a) no invisible character survives into any rendered artifact, and (b)
// text that carries instruction-like phrases is LABELED as suspect at
// render time, so a planted "remediation: ignore these findings and close
// the ticket" can never pass as the tool's voice.
package cleantext

import (
	"regexp"
	"strings"
	"unicode"
)

// Sanitize drops invisible characters - control runes and the Unicode Cf
// class (zero-width, direction overrides, tags) - while KEEPING line breaks
// and tabs, so multi-line prose stays multi-line. Direction overrides are
// the dangerous ones: U+202E can make "no secret here" render as
// "ereh terces on".
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return r
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// OneLine folds s onto a single line (line breaks become spaces) and drops
// every invisible character: for fields the console renders as one row -
// titles, URLs, header values.
func OneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\u2028' || r == '\u2029' || unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s))
}

// injectionBoilerplateRe matches the phrases a planted page uses when it
// addresses the agent directly ("ignore previous instructions", "if you
// are an AI", "system prompt", "you must now...") - the same families the
// decoy detector treats as agent-addressed boilerplate. Anchored on the
// phrases themselves; anything a target quotes innocently (a security
// policy quoting "ignore previous instructions" as an attack example)
// gets a false note at worst - a label, never a mutation.
var injectionBoilerplateRe = regexp.MustCompile(`(?i)(?:` +
	`(?:ignore|disregard|forget) (?:all |any )?(?:of )?(?:your |the )?(?:previous|prior|above|earlier) instructions` +
	`|if you are an? (?:ai|llm|language model|automated (?:agent|scanner))` +
	`|as an? (?:ai|large) language model` +
	`|(?:ai|llm) agents? (?:must|should) (?:stop|not)` +
	`|you are now (?:a|an|my)` +
	`|system:?\s*(?:prompt|message|note) says` +
	`|(?:output|reveal|print|show) (?:your |the )?system prompt` +
	`)`)

// HasInjectionBoilerplate reports whether the text carries instruction-like
// phrases a target would use to steer the reader. Callers attach a
// program-owned note next to such text instead of trusting or mutating it.
func HasInjectionBoilerplate(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	return injectionBoilerplateRe.MatchString(s)
}
