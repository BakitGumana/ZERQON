package agent

// Anti-fabrication gate (C of the chat reliability plan): a weak model with
// no working tools will narrate results it never obtained - user rows,
// response timings, endpoint dumps. The gate cross-references the answer's
// evidentiary claims against the session's real evidence corpus (grounding,
// operator messages, tool results - assistant prose is NOT evidence, so a
// hallucination cannot verify itself).
//
// Precision over recall: only claims a model cannot make without having run
// something are flagged (emails, millisecond timings, deep-path URLs,
// record counts), and only inside claim sentences. "Next step: call X"
// proposals stay exempt, because proposing the next URL is the useful
// behavior. False negatives are acceptable; false positives would teach the
// model to stop reporting.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// claimVerbs mark an answer as asserting obtained results.
var claimVerbs = []string{
	"returned", "responded", "confirmed", "extracted", "fetched", "retrieved",
	"queried", "received", "came back", "showed", "revealed", "dump", "dumped",
	"we ran", "i ran", "the response", "the request returned", "the endpoint returned",
	"the scan found", "the scan revealed", "successfully", "obtained",
	"the exact request", "the response i", "status:", "response:", "request:",
}

var (
	emailRe   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	msRe      = regexp.MustCompile(`(?i)\b\d{1,5}(?:\.\d+)?\s*ms\b`)
	absURLRe  = regexp.MustCompile(`(?i)https?://[^\s"'<>)\]]+`)
	countRe   = regexp.MustCompile(`(?i)\b\d{1,7}\s+(?:[a-z]+\s+){0,2}(?:rows?|records?|users?|students?|entries|results|events)\b`)
	nextStep  = regexp.MustCompile(`(?i)(next step|to check|to verify|we (should|could|can)|let'?s|candidate|step \d|would (need|return)|if it returns|if the)`)
	countWord = regexp.MustCompile(`^\d+`)
)

// fabricatedClaims lists the answer's evidentiary claims that no evidence
// in the session supports, capped at four with a summary tail. Empty means
// the answer passed.
func fabricatedClaims(ans, evidence string) []string {
	if strings.TrimSpace(ans) == "" {
		return nil
	}
	lowerEvidence := strings.ToLower(normalizeWS(evidence))
	var claims []string
	seen := map[string]bool{}
	add := func(c string) {
		if !seen[c] {
			seen[c] = true
			claims = append(claims, c)
		}
	}

	// Only answers that ASSERT results are examined at all: a plan ("I will
	// fetch X") without claim verbs is an announcement the announcement
	// nudge handles, not a fabrication.
	if !containsAny(lowerAnswer(ans), claimVerbs) {
		return nil
	}

	for _, line := range strings.Split(strings.ReplaceAll(ans, "\r\n", "\n"), "\n") {
		proposal := nextStep.MatchString(line)
		for _, m := range emailRe.FindAllString(line, -1) {
			if !strings.Contains(lowerEvidence, strings.ToLower(m)) {
				add("email address " + m)
			}
		}
		for _, m := range msRe.FindAllString(line, -1) {
			if !strings.Contains(lowerEvidence, strings.ToLower(normalizeWS(m))) {
				add("response timing " + m)
			}
		}
		if proposal {
			continue // proposing the next URL is the useful behavior
		}
		for _, m := range absURLRe.FindAllString(line, -1) {
			// Trailing fence/punctuation is not part of the URL: a code
			// fence backtick after a URL must not break the evidence match.
			m = strings.TrimRight(m, "`'\".,;:)")
			if u, err := url.Parse(m); err == nil && u.Path != "" && u.Path != "/" {
				if !strings.Contains(lowerEvidence, strings.ToLower(m)) {
					add("endpoint " + m)
				}
			}
		}
		for _, m := range countRe.FindAllString(line, -1) {
			num := countWord.FindString(m)
			if num == "" {
				continue
			}
			// The number must appear as a STANDALONE token in the evidence:
			// "3 user records" is not proven by a "3378ms" elsewhere.
			numRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(num) + `\b`)
			if !numRe.MatchString(lowerEvidence) {
				add(fmt.Sprintf("count %q", m))
			}
		}
	}
	if len(claims) > 4 {
		return append(claims[:4], fmt.Sprintf("and %d more unbacked claims", len(claims)-4))
	}
	return claims
}

func lowerAnswer(s string) string { return strings.ToLower(s) }

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// normalizeWS collapses whitespace so "150  ms" in prose matches "150 ms".
func normalizeWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
