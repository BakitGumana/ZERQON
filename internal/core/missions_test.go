package core

// Mission tests (Session 7): the brain mission table, budget resolution,
// legacy-mode mapping, and validation.

import "testing"

func TestMissionSpecs(t *testing.T) {
	specs := MissionSpecs()
	if len(specs) != 4 {
		t.Fatalf("expected 4 missions, got %d", len(specs))
	}
	want := map[Mission]struct {
		ladder  Mode
		mul     float64
		confirm bool
	}{
		MissionRecon:     {ModePassive, 0.25, false},
		MissionAnalyst:   {ModeSafe, 1.0, false},
		MissionPentester: {ModeActive, 1.2, true},
		MissionAuditor:   {ModeAggressive, 2.0, false},
	}
	for _, spec := range specs {
		w := want[spec.Mission]
		if spec.Ladder != w.ladder {
			t.Errorf("%s: ladder %s, want %s", spec.Mission, spec.Ladder, w.ladder)
		}
		if spec.BudgetMul != w.mul {
			t.Errorf("%s: budget multiplier %v, want %v", spec.Mission, spec.BudgetMul, w.mul)
		}
		if spec.RequiresConfirmation != w.confirm {
			t.Errorf("%s: requiresConfirmation %v, want %v", spec.Mission, spec.RequiresConfirmation, w.confirm)
		}
	}
}

func TestParseMission(t *testing.T) {
	for _, m := range []string{"recon", "analyst", "pentester", "auditor"} {
		if _, ok := ParseMission(m); !ok {
			t.Errorf("ParseMission(%q) rejected", m)
		}
	}
	if _, ok := ParseMission("roast"); ok {
		t.Error("legacy mode string accepted as a mission")
	}
	if _, ok := ParseMission(""); ok {
		t.Error("empty accepted as a mission")
	}
}

func TestApplyMissionBudgets(t *testing.T) {
	// default budgets scale
	s := DefaultSettings()
	if err := s.ApplyMission(MissionRecon); err != nil {
		t.Fatal(err)
	}
	if s.Mode != ModePassive {
		t.Errorf("recon ladder: %s, want passive", s.Mode)
	}
	if s.MaxRequests != 1250 { // 5000 * 0.25
		t.Errorf("recon MaxRequests: %d, want 1250", s.MaxRequests)
	}
	if s.MaxPages != 25 { // 100 * 0.25
		t.Errorf("recon MaxPages: %d, want 25", s.MaxPages)
	}
	// auditor scales up
	a := DefaultSettings()
	if err := a.ApplyMission(MissionAuditor); err != nil {
		t.Fatal(err)
	}
	if a.Mode != ModeAggressive || a.MaxRequests != 10000 {
		t.Errorf("auditor: mode %s requests %d, want aggressive/10000", a.Mode, a.MaxRequests)
	}
	// explicit caller budgets always win (set BEFORE ApplyMission)
	e := DefaultSettings()
	e.MaxRequests = 777
	if err := e.ApplyMission(MissionAuditor); err != nil {
		t.Fatal(err)
	}
	if e.MaxRequests != 777 {
		t.Errorf("explicit budget overwritten: %d, want 777", e.MaxRequests)
	}
	// unknown mission rejected
	u := DefaultSettings()
	if err := u.ApplyMission(Mission("roast")); err == nil {
		t.Error("unknown mission accepted")
	}
}

func TestMissionFromMode(t *testing.T) {
	cases := map[Mode]Mission{
		ModePassive:    MissionRecon,
		ModeSafe:       MissionAnalyst,
		"":             MissionAnalyst,
		ModeActive:     MissionPentester,
		ModeAggressive: MissionAuditor,
		ModeRoast:      MissionAuditor,
	}
	for mode, want := range cases {
		if got := MissionFromMode(mode); got != want {
			t.Errorf("MissionFromMode(%q) = %q, want %q", mode, got, want)
		}
	}
}

func TestSettingsValidMission(t *testing.T) {
	s := DefaultSettings()
	s.Target = "https://demo.test"
	s.Mission = MissionAnalyst
	if err := s.Valid(); err != nil {
		t.Errorf("valid mission rejected: %v", err)
	}
	s.Mission = Mission("stealth")
	if err := s.Valid(); err != ErrBadMode {
		t.Errorf("bad mission: err %v, want ErrBadMode", err)
	}
}
