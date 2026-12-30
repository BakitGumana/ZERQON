package orchestrator

// Structural blind spots (C6): the predictable gaps a senior tester derives
// from the recorded profile WITHOUT the model - a stack that names a
// surface, a missing credential that re-classes every authz result, a
// waived cell that is a hole until tested. Computed from the canonical
// snapshot, rendered as the case file's BLIND SPOTS section next to the
// fact-derived OBSERVATION GAPS, and ranked priority 0 so the budget's
// drop order cannot silently remove them. Purely advisory: the model still
// decides what to do about them.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// blindSpotMaxLines bounds the rendered section.
const blindSpotMaxLines = 8

// structuralBlindSpots derives the profile-level blind spots from the
// canonical snapshot. Every rule is deterministic: a recorded technology
// implies a canonical surface, a missing credential re-classes authz
// results, a waived cell is a hole.
func structuralBlindSpots(snap *knowledge.Snapshot) []string {
	if snap == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(line string) {
		if !seen[line] && len(out) < blindSpotMaxLines {
			seen[line] = true
			out = append(out, line)
		}
	}
	techs := map[string]bool{}
	identities := 0
	for _, e := range snap.Entities {
		switch e.Kind {
		case knowledge.EntityTechnology:
			techs[strings.ToLower(e.Key)] = true
		case knowledge.EntityIdentity:
			identities++
		}
	}
	// Coverage questions and endpoints recorded so far - the "already
	// covered" check for the tech-implied surfaces.
	questions := strings.Builder{}
	endpoints := strings.Builder{}
	for _, c := range snap.Coverage {
		questions.WriteString(strings.ToLower(c.Question))
		questions.WriteString(" ")
		questions.WriteString(strings.ToLower(c.Method))
		questions.WriteString(" ")
	}
	for _, e := range snap.Entities {
		if e.Kind == knowledge.EntityEndpoint {
			endpoints.WriteString(strings.ToLower(e.Key))
			endpoints.WriteString(" ")
		}
	}
	covered := func(needles ...string) bool {
		hay := questions.String() + endpoints.String()
		for _, n := range needles {
			if strings.Contains(hay, n) {
				return true
			}
		}
		return false
	}
	techHas := func(substrings ...string) bool {
		for t := range techs {
			for _, s := range substrings {
				if strings.Contains(t, s) {
					return true
				}
			}
		}
		return false
	}
	// Stack-implied surfaces: a technology names a canonical attack
	// surface; if no coverage cell or endpoint touches it, it is a blind
	// spot by construction.
	switch {
	case techHas("graphql", "apollo", "hasura"):
		if !covered("introspect", "__schema", "graphql") {
			add("GraphQL detected: introspection (__schema) and the GraphQL surface are untested")
		}
	case techHas("spring", "spring boot", "springboot"):
		if !covered("actuator") {
			add("Spring Boot detected: actuator endpoints (/actuator, /actuator/env, /actuator/heapdump) are untested")
		}
	case techHas("wordpress", "wp-"):
		if !covered("wp-json", "xmlrpc") {
			add("WordPress detected: wp-json user enumeration and xmlrpc.php are untested")
		}
	case techHas("jenkins"):
		if !covered("/script", "groovy") {
			add("Jenkins detected: /script console and Groovy endpoints are untested")
		}
	}
	// Missing credentials re-class every authz result: without a recorded
	// identity, every authorization cell was tested ANONYMOUSLY.
	authzCells := 0
	for _, c := range snap.Coverage {
		if knowledge.AuthzQuestion(c.Question) {
			authzCells++
		}
	}
	if authzCells > 0 && identities == 0 {
		add(fmt.Sprintf("%d authorization coverage cell(s) exist but NO credential or identity was recorded - every authz result is ANONYMOUS-ONLY; authenticated authorization is untested", authzCells))
	}
	// Waived cells are holes the campaign chose to skip - blind until
	// tested, named so the planner (and the operator) cannot forget them.
	var waived []string
	for _, c := range snap.Coverage {
		if c.State == knowledge.CoverageOutOfScope {
			waived = append(waived, c.ID)
		}
	}
	if len(waived) > 0 {
		sort.Strings(waived)
		add(fmt.Sprintf("%d coverage cell(s) WAIVED (%s) - waived ground is blind until tested", len(waived), strings.Join(waived[:min(len(waived), 3)], ", ")))
	}
	// A campaign that never ran an auth-matrix attempt but probed
	// authenticated-looking surfaces: the auth posture is unknown.
	if authzCells > 0 && identities > 0 {
		matrix := false
		for _, a := range snap.Attempts {
			if knowledge.AuthzMethod(a.Technique) {
				matrix = true
				break
			}
		}
		if !matrix {
			add("identities were recorded but no auth_matrix attempt ran - the authorization matrix is untested")
		}
	}
	return out
}

// renderBlindSpots renders the BLIND SPOTS case-file section.
func renderBlindSpots(snap *knowledge.Snapshot) string {
	lines := structuralBlindSpots(snap)
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("BLIND SPOTS (engine-computed from the recorded profile - deterministic gaps a senior tester would derive; advisory, the decision is yours):\n")
	for _, l := range lines {
		b.WriteString("  - " + l + "\n")
	}
	return b.String()
}
