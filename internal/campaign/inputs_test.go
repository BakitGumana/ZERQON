package campaign

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/scopefile"
)

func TestScopeFileChecks(t *testing.T) {
	keyDir := t.TempDir()
	t.Setenv("ZERQON_SECRET_KEY", "")
	key, err := ScopeKey(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	file := func(s scopefile.ScopeFile, sign bool, tamper func(*scopefile.ScopeFile)) []byte {
		s.Version, s.Target = scopefile.Version, "https://app.test:8443"
		if sign {
			s.Sign(key)
		}
		if tamper != nil {
			tamper(&s)
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	widen := func(s *scopefile.ScopeFile) { s.Hosts = []string{"extra.test"} }
	for _, tc := range []struct {
		name         string
		file         []byte
		target, want string
		allow        bool
	}{
		{"signed", file(scopefile.ScopeFile{}, true, nil), "app.test", "", false},
		{"unsigned", file(scopefile.ScopeFile{}, false, nil), "app.test", "unsigned", false},
		{"unsigned allowed", file(scopefile.ScopeFile{}, false, nil), "app.test", "", true},
		{"tampered is never allowed", file(scopefile.ScopeFile{}, true, widen), "app.test", "failed signature", true},
		{"other target", file(scopefile.ScopeFile{}, true, nil), "other.test", "not in the scope", false},
		{"unenforceable limit", file(scopefile.ScopeFile{RateRPM: 5}, true, nil), "app.test", "rate_rpm", false},
	} {
		_, err := Load(tc.target, Options{Scope: tc.file, AllowUnsigned: tc.allow, KeyDir: keyDir}, time.Now())
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestTimeBox(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	tb, err := timeBox(nil, Options{Window: "Fri-Mon,Wed 22:00-04:00", StopAt: "4h", StopSeverity: "High"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tb.Schedule.Days, ",") != "Fri,Sat,Sun,Mon,Wed" || !tb.StopAt.Equal(now.Add(4*time.Hour)) || tb.StopOnSeverity != core.SevHigh {
		t.Fatalf("%+v %+v", tb, tb.Schedule)
	}
	if tb, err = timeBox(nil, Options{}, now); tb != nil || err != nil {
		t.Fatal("no flags, no box")
	}
	if tb, err = timeBox(nil, Options{StopAt: "2026-12-31T14:00:00Z"}, now); err != nil || !tb.StopAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("RFC 3339: %+v %v", tb, err)
	}
	for _, o := range []Options{
		{Window: "9-18"}, {Window: "Xyz 09:00-18:00"}, {Window: "09:00-18:00", WindowTZ: "No/Where"}, {WindowTZ: "UTC"},
		{StopAt: "2020-01-01 10:00"}, {StopAt: "soon"}, {StopSeverity: "severe"},
	} {
		if _, err := timeBox(nil, o, now); err == nil {
			t.Errorf("%+v must be refused", o)
		}
	}
	if _, err := timeBox(&scopefile.ScopeFile{Window: &scopefile.Window{}}, Options{Window: "09:00-18:00"}, now); err == nil {
		t.Error("a flag must not override the signed window")
	}
}
