package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/memory"
)

func TestCampaignInputsBriefingAndMemory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AppData", dir)         // Windows
	t.Setenv("XDG_CONFIG_HOME", dir) // Linux
	t.Setenv("HOME", dir)            // macOS
	file := filepath.Join(dir, "req.txt")
	if err := os.WriteFile(file, []byte(`curl 'https://app.test/a?key=SECRETVAL' -H 'Cookie: sid=SECRETSID'`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	in, err := loadCampaignInputs("https://app.test", campaignInputOpts{importFile: file}, now)
	if err != nil {
		t.Fatal(err)
	}
	if in.Session == nil || in.Session.CookieA != "sid=SECRETSID" || !strings.Contains(in.Briefing, "GET /a") || strings.Contains(in.Briefing, "SECRET") {
		t.Fatalf("session=%+v briefing=%q", in.Session, in.Briefing)
	}
	finds := []core.Finding{
		{Title: "IDOR on /a", Severity: core.SevHigh, Verdict: core.VerdictVulnerable},
		{Title: "maybe", Verdict: core.VerdictSuspected},
	}
	for i, want := range []int{1, 0} { // the second run learns nothing new
		if n, err := in.Remember(finds, "task-1", now); err != nil || n != want {
			t.Fatalf("run %d: remembered %d (%v), want %d", i, n, err, want)
		}
	}
	next, err := loadCampaignInputs("app.test", campaignInputOpts{}, now)
	if err != nil || !strings.Contains(next.Briefing, "IDOR on /a") {
		t.Fatalf("the next campaign must be briefed: %q (%v)", next.Briefing, err)
	}
	other, err := loadCampaignInputs("other.test", campaignInputOpts{}, now)
	if err != nil || other.Briefing != "" {
		t.Fatalf("another host must not see it: %q (%v)", other.Briefing, err)
	}
	if p, _ := memory.Open(memory.DefaultDir()); len(p.Entries) != 1 || !strings.HasPrefix(p.Dir, dir) {
		t.Fatalf("%s: %+v", p.Dir, p.Entries)
	}
}

func TestSkillOnlyFromWinningAttempt(t *testing.T) {
	snap := &knowledge.Snapshot{
		Attempts: []knowledge.Attempt{
			{ID: "at_1", Objective: "Read another user's order", Approach: "swap the id", Valid: true},
			{ID: "at_2", Objective: "x", Approach: "y", Valid: true},
			{ID: "at_3", Objective: "x", Approach: "send password=hunter2secret", Valid: true},
		},
		Findings: []knowledge.Finding{{ID: "f1", Title: "IDOR", AttemptID: "at_1"}, {ID: "f3", Title: "Weak login", AttemptID: "at_3"}},
	}
	sk, err := skillFromSnapshot(snap, "at_1", false, time.Now())
	if err != nil || !strings.Contains(sk.Body, "swap the id") || !strings.Contains(sk.Body, "IDOR") {
		t.Fatalf("%+v %v", sk, err)
	}
	for _, id := range []string{"at_2", "at_3", "at_9"} {
		if _, err := skillFromSnapshot(snap, id, false, time.Now()); err == nil {
			t.Errorf("%s must be refused", id)
		}
	}
	if _, err := skillFromSnapshot(snap, "at_3", true, time.Now()); err != nil {
		t.Error(err)
	}
}
