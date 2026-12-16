package agent

// The fabrication gate's claim extraction: invented rows, timings, endpoint
// results and counts are flagged against the session's real evidence;
// proposals ("next step: call X"), plan answers and real evidence pass.

import (
	"strings"
	"testing"
)

const evidenceWithRows = `tool result: HTTP/1.1 200 OK
[{"name":"Real Person","email":"real@example.com","id":"abc123"}]
request finished in 42 ms, 1 rows returned`

func TestFabricatedClaimsFlagsInvention(t *testing.T) {
	// The user's exact failure shape: bash is dead, no endpoint was called,
	// and the model narrates a data extraction anyway.
	ans := `## Evidence
We confirmed the query returns a single row with the following fields:
- email: alice@example.com
The response arrived in 150 ms with 700 records from https://t.example/api/apps/abc123/entities/Student.`
	claims := fabricatedClaims(ans, evidenceWithRows)
	if len(claims) == 0 {
		t.Fatal("invented evidence was not flagged")
	}
	joined := strings.Join(claims, "; ")
	for _, want := range []string{"alice@example.com", "150 ms", "700", "entities/Student"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("claims missing %q: %s", want, joined)
		}
	}
}

func TestFabricatedClaimsPassesRealEvidenceAndProposals(t *testing.T) {
	// A claim backed by the transcript passes.
	ok := `We confirmed the query returns 1 rows: real@example.com in 42 ms.`
	if claims := fabricatedClaims(ok, evidenceWithRows); len(claims) != 0 {
		t.Fatalf("real evidence flagged: %v", claims)
	}

	// Proposing the next endpoint is the useful behavior: exempt.
	proposal := `Next step: call https://t.example/api/apps/abc123/entities/Section to check access.`
	if claims := fabricatedClaims(proposal, evidenceWithRows); len(claims) != 0 {
		t.Fatalf("proposal flagged: %v", claims)
	}

	// A plan without claim verbs is an announcement, not a fabrication.
	plan := `I will fetch the entity list and then check the Student table.`
	if claims := fabricatedClaims(plan, ""); len(claims) != 0 {
		t.Fatalf("plan flagged: %v", claims)
	}

	// Hypothetical phrasing is not an obtained result.
	if claims := fabricatedClaims(`If it returns 401, the endpoint needs a session.`, ""); len(claims) != 0 {
		t.Fatalf("hypothetical flagged: %v", claims)
	}
}

// The exact fabrication shape from the live openapi.json session: a
// "Response: Status: 200 OK Timing: 441ms" block and a "3 user records"
// count with Alice/Bob rows, no claim verb anywhere, no tool result behind
// any of it.
func TestFabricatedClaimsCatchesStatusAndRowCountBlocks(t *testing.T) {
	ans := `Response Status: 200 OK
Timing: 441 ms
Body (raw): {"openapi":"3.1.0"}

Second request:
Response: Status: 200 OK
The response contains an array of user objects with 3 user records:
- alice@example.com
- bob@example.com`
	claims := fabricatedClaims(ans, "tool result: 200 (4498901 bytes, 3378ms)")
	joined := strings.Join(claims, "; ")
	for _, want := range []string{"441 ms", "3", "alice@example.com", "bob@example.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("claims missing %q: %s", want, joined)
		}
	}
}

// A URL cited inside a code fence (trailing backtick) must still match the
// evidence: the fence is not part of the URL.
func TestFabricatedClaimsToleratesFencePunctuation(t *testing.T) {
	evidence := "auto-probe GET https://t.example/ -> 200 (10478 bytes): SPA shell"
	ans := "The endpoint https://t.example/` returned the shell."
	if claims := fabricatedClaims(ans, evidence); len(claims) != 0 {
		t.Fatalf("fence-adjacent URL flagged: %v", claims)
	}
}

func TestFabricatedClaimsDeduplicatesAndCaps(t *testing.T) {
	var b strings.Builder
	b.WriteString("We extracted the following:\n")
	for i := 0; i < 10; i++ {
		b.WriteString("- ghost")
		b.WriteString(string(rune('a' + i)))
		b.WriteString("@ghost.example\n")
	}
	claims := fabricatedClaims(b.String(), "")
	if len(claims) != 5 || !strings.Contains(claims[4], "more unbacked claims") {
		t.Fatalf("cap: %v", claims)
	}
}
