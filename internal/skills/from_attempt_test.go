package skills

// P10 tests: a marked winning approach becomes a pack file whose body
// carries the approach, the observed outcome and the finding - and the
// Store.Load path reads it back for every future briefing.

import (
	"strings"
	"testing"
	"time"
)

func TestSkillFromAttemptShape(t *testing.T) {
	sk, err := SkillFromAttempt(AttemptSkillInput{
		AttemptID: "att_ab12cd34",
		Objective: "[exploit] extract the admin session via IDOR",
		Approach:  "auth_matrix: swap the session cookie's user id 1→2 against /api/user, then fetch /api/user/2 directly",
		Summary:   "id=2 returned another principal's email and SSN verbatim",
		Findings:  []string{"IDOR on /api/user exposes arbitrary records"},
		WrittenBy: "operator",
	}, time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sk.Name, "win-extract-the-admin-session-via-idor-") {
		t.Fatalf("skill name: %q", sk.Name)
	}
	for _, want := range []string{"auth_matrix", "Observed: id=2 returned", "Produced: IDOR on /api/user"} {
		if !strings.Contains(sk.Body, want) {
			t.Fatalf("skill body missing %q:\n%s", want, sk.Body)
		}
	}
}

func TestSkillFromAttemptRefusesApproachless(t *testing.T) {
	if _, err := SkillFromAttempt(AttemptSkillInput{Objective: "[exploit] x"}, time.Now()); err == nil {
		t.Fatal("an approachless attempt captures nothing")
	}
}

func TestPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	sk, err := SkillFromAttempt(AttemptSkillInput{
		AttemptID: "att_ff00", Objective: "[exploit] bypass the rate limit",
		Approach: "session rotation across X-Forwarded-For values",
		Summary:  "limit window reset per XFF value", WrittenBy: "op",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path, err := Persist(dir, sk)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(path, sk.Name+".md") {
		t.Fatalf("path: %s", path)
	}
	store, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := store.Get(sk.Name)
	if !ok {
		t.Fatalf("the persisted skill must load back by name (have %v)", store.Names())
	}
	if !strings.Contains(got.Body, "X-Forwarded-For") {
		t.Fatalf("reloaded body lost the approach: %q", got.Body)
	}
}

func TestSkillNamesCannotEscapeTheDir(t *testing.T) {
	sk, err := SkillFromAttempt(AttemptSkillInput{AttemptID: "att_../../../x\nname: y", Objective: "o", Approach: "a"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(sk.Name, "./\\\n") {
		t.Fatalf("unsafe name %q", sk.Name)
	}
	for _, name := range []string{"../x", `..\x`, "a/b", "C:x", "a\ntags: [z]", ".hidden", ".."} {
		if p, err := Persist(t.TempDir(), Skill{Name: name, Body: "b"}); err == nil {
			t.Errorf("%q must be refused, wrote %s", name, p)
		}
	}
}
