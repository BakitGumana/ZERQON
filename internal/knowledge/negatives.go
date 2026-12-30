package knowledge

import (
	"fmt"
	"strings"
)

// Honest negatives (P2): every coverage cell that closed as
// tested_no_signal is PROOF OF ABSENCE - what was tested, how, and what
// the clean response was. Clients ask "did you check X?" constantly; the
// coverage matrix answers with evidence instead of a promise. The records
// are derived, never self-declared: a cell only reaches no_signal through
// a valid completed attempt.

// NegativeRecord is one tested-and-clean line for the report's "Tested
// and clean" section.
type NegativeRecord struct {
	CellID      string `json:"cell_id"`
	Subject     string `json:"subject"`
	Question    string `json:"question"`
	Method      string `json:"method,omitempty"`
	AuthContext string `json:"auth_context,omitempty"`
	Attempts    int    `json:"attempts"`
	LastReason  string `json:"last_reason,omitempty"`
}

// TestedCleanRecords derives the negative records from a snapshot: every
// coverage cell the campaign closed with a valid no-signal result.
// Waived/blocked/inconclusive cells are NOT here - a waiver is a skip, not
// a clean bill, and an inconclusive test proved nothing either way.
func TestedCleanRecords(snap *Snapshot) []NegativeRecord {
	if snap == nil {
		return nil
	}
	out := make([]NegativeRecord, 0, len(snap.Coverage))
	for _, c := range snap.Coverage {
		if c.State != CoverageNoSignal {
			continue
		}
		subject := c.SubjectName
		if subject == "" {
			subject = c.SubjectID
		}
		out = append(out, NegativeRecord{
			CellID:      c.ID,
			Subject:     subject,
			Question:    c.Question,
			Method:      c.Method,
			AuthContext: c.AuthContext,
			Attempts:    c.ValidAttempts,
			LastReason:  c.LastReason,
		})
	}
	return out
}

// RenderTestedClean renders the report's "Tested and clean" section: the
// answer to "did you check X?" with the evidence attached.
func RenderTestedClean(records []NegativeRecord) string {
	if len(records) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Tested and clean\n\n")
	b.WriteString("These checks RAN and came back clean - valid attempts with real responses, not promises. ")
	b.WriteString("A clean line is evidence of absence for exactly the stated scope and method.\n\n")
	for _, r := range records {
		line := "- **" + r.Question + "** — tested on " + r.Subject
		if r.Method != "" {
			line += " via " + r.Method
		}
		if r.AuthContext != "" {
			line += " (" + r.AuthContext + ")"
		}
		line += fmt.Sprintf(" — %d valid attempt(s), no signal", r.Attempts)
		b.WriteString(line + "\n")
		if r.LastReason != "" {
			b.WriteString("  - observed: " + truncateNeg(r.LastReason, 200) + "\n")
		}
	}
	return b.String()
}

func truncateNeg(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
