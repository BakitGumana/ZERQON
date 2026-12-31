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
	"github.com/BakitGumana/zerqon/internal/scopefile"
	"github.com/BakitGumana/zerqon/internal/storage"
)

func TestCampaignScopeGate(t *testing.T) {
	scopeOpts.keyDir = t.TempDir()
	t.Cleanup(func() { scopeOpts.keyDir = "" })
	t.Setenv("ZERQON_SECRET_KEY", "")
	key, err := scopeKey()
	if err != nil {
		t.Fatal(err)
	}
	write := func(s scopefile.ScopeFile, sign bool, tamper func(*scopefile.ScopeFile)) string {
		s.Version, s.Target = scopefile.Version, "https://app.test:8443"
		if sign {
			s.Sign(key)
		}
		if tamper != nil {
			tamper(&s)
		}
		path := filepath.Join(t.TempDir(), "scope.json")
		if err := s.Save(path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	widen := func(s *scopefile.ScopeFile) { s.Hosts = []string{"extra.test"} }
	for _, tc := range []struct {
		name, path, target, want string
		allow                    bool
	}{
		{"signed", write(scopefile.ScopeFile{}, true, nil), "app.test", "", false},
		{"unsigned", write(scopefile.ScopeFile{}, false, nil), "app.test", "unsigned", false},
		{"unsigned allowed", write(scopefile.ScopeFile{}, false, nil), "app.test", "", true},
		{"tampered is never allowed", write(scopefile.ScopeFile{}, true, widen), "app.test", "failed signature", true},
		{"other target", write(scopefile.ScopeFile{}, true, nil), "other.test", "not in the scope", false},
		{"unenforceable limit", write(scopefile.ScopeFile{RateRPM: 5}, true, nil), "app.test", "rate_rpm", false},
	} {
		_, err := loadCampaignScope(tc.target, tc.path, tc.allow)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestCampaignTimeBoxFlags(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	tb, err := campaignTimeBox(nil, campaignInputOpts{window: "Fri-Mon,Wed 22:00-04:00", stopAt: "4h", stopSeverity: "High"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tb.Schedule.Days, ",") != "Fri,Sat,Sun,Mon,Wed" || !tb.StopAt.Equal(now.Add(4*time.Hour)) || tb.StopOnSeverity != core.SevHigh {
		t.Fatalf("%+v %+v", tb, tb.Schedule)
	}
	if tb, err = campaignTimeBox(nil, campaignInputOpts{}, now); tb != nil || err != nil {
		t.Fatal("no flags, no box")
	}
	for _, o := range []campaignInputOpts{
		{window: "9-18"}, {window: "Xyz 09:00-18:00"}, {window: "09:00-18:00", windowTZ: "No/Where"}, {windowTZ: "UTC"},
		{stopAt: "2020-01-01 10:00"}, {stopAt: "soon"}, {stopSeverity: "severe"},
	} {
		if _, err := campaignTimeBox(nil, o, now); err == nil {
			t.Errorf("%+v must be refused", o)
		}
	}
	if _, err := campaignTimeBox(&scopefile.ScopeFile{Window: &scopefile.Window{}}, campaignInputOpts{window: "09:00-18:00"}, now); err == nil {
		t.Error("a flag must not override the signed window")
	}
}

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
	if in.session == nil || in.session.CookieA != "sid=SECRETSID" || !strings.Contains(in.briefing, "GET /a") || strings.Contains(in.briefing, "SECRET") {
		t.Fatalf("session=%+v briefing=%q", in.session, in.briefing)
	}
	finds := []storage.Finding{
		{Finding: core.Finding{Title: "IDOR on /a", Severity: core.SevHigh, Verdict: core.VerdictVulnerable}},
		{Finding: core.Finding{Title: "maybe", Verdict: core.VerdictSuspected}},
	}
	for i, want := range []int{1, 0} { // the second run learns nothing new
		if n, err := in.rememberFindings(finds, "task-1", now); err != nil || n != want {
			t.Fatalf("run %d: remembered %d (%v), want %d", i, n, err, want)
		}
	}
	next, err := loadCampaignInputs("app.test", campaignInputOpts{}, now)
	if err != nil || !strings.Contains(next.briefing, "IDOR on /a") {
		t.Fatalf("the next campaign must be briefed: %q (%v)", next.briefing, err)
	}
	other, err := loadCampaignInputs("other.test", campaignInputOpts{}, now)
	if err != nil || other.briefing != "" {
		t.Fatalf("another host must not see it: %q (%v)", other.briefing, err)
	}
	if p, _ := memory.Open(memoryDir()); len(p.Entries) != 1 || !strings.HasPrefix(p.Dir, dir) {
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
