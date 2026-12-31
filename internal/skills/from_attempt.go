package skills

// P10 - let the model write the methodology: the operator marks a winning
// approach and the skill file is WRITTEN from the canonical attempt record
// - objective, approach, payloads, what the responses looked like, and the
// finding it produced. Methodology that captures itself, then replays in
// every future campaign through the same Relevant() path the briefing
// already uses.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// AttemptSkillInput is what a winning attempt contributes.
type AttemptSkillInput struct {
	CampaignID string
	AttemptID  string
	Objective  string
	Approach   string
	Summary    string
	Result     string
	Findings   []string // titles of findings the attempt produced
	WrittenBy  string   // the operator who marked it
}

// SkillFromAttempt renders a Skill from the canonical attempt record: the
// name is attempt-derived and stable, the body is the approach + observed
// outcome, and the result states what it proved.
func SkillFromAttempt(in AttemptSkillInput, at time.Time) (Skill, error) {
	name := skillNameFrom(in.Objective, in.AttemptID)
	if strings.TrimSpace(in.Approach) == "" {
		return Skill{}, fmt.Errorf("skill: the attempt declared no approach - nothing to capture")
	}
	var b strings.Builder
	b.WriteString("Captured from a campaign that won with this exact approach.\n")
	b.WriteString("Preconditions: the same surface class and auth posture as the source campaign.\n")
	b.WriteString("Steps:\n")
	b.WriteString(strings.TrimSpace(in.Approach) + "\n")
	if in.Summary != "" {
		b.WriteString("Observed: " + strings.TrimSpace(in.Summary) + "\n")
	}
	if len(in.Findings) > 0 {
		b.WriteString("Produced: " + strings.Join(in.Findings, "; ") + "\n")
	}
	return Skill{
		Name: name,
		Body: strings.TrimSpace(b.String()),
		Tags: []string{"win", "methodology"},
	}, nil
}

// skillNameFrom derives a stable skill name from the objective: the kind
// prefix dropped, prose collapsed to dashes, attempt-suffixed so two wins
// with the same objective coexist.
func skillNameFrom(objective, attemptID string) string {
	o := objective
	if i := strings.Index(o, "]"); i > 0 && strings.HasPrefix(o, "[") {
		o = o[i+1:]
	}
	o = strings.ToLower(strings.TrimSpace(o))
	var b strings.Builder
	lastDash := false
	for _, r := range o {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteRune('-')
				lastDash = true
			}
		}
	}
	name := strings.Trim(b.String(), "-")
	if len(name) > 48 {
		name = name[:48]
	}
	suffix := attemptID
	if i := strings.LastIndex(attemptID, "_"); i >= 0 {
		suffix = attemptID[i+1:]
	}
	suffix = strings.Trim(distillNameSanitize.ReplaceAllString(strings.ToLower(suffix), "-"), "-")
	if suffix == "" {
		suffix = fmt.Sprint(time.Now().Unix())
	}
	return "win-" + name + "-" + suffix
}

// packName is the grammar of a persisted pack name.
var packName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// Persist writes the skill into the operator's local skill dir as a pack
// the Store.Load reads back: markdown with front matter, same shape as the
// shipped packs (local-first: the operator's machine holds the
// methodology).
func Persist(dir string, sk Skill) (string, error) {
	if strings.TrimSpace(sk.Name) == "" {
		return "", fmt.Errorf("skill: unnamed skill")
	}
	// The name becomes a file name and a front-matter line: a separator,
	// "..", or newline would escape one or the other.
	if len(sk.Name) > 128 || !packName.MatchString(sk.Name) {
		return "", fmt.Errorf("skill: %q is not a valid pack name", sk.Name)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "name: %s\n", sk.Name)
	fmt.Fprintf(&b, "tags: [win, methodology]\n")
	b.WriteString("---\n\n")
	b.WriteString(sk.Body)
	b.WriteString("\n")
	path := filepath.Join(dir, sk.Name+".md")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}
