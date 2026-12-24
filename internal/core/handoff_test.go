package core

// Engine-side handoff test (Session 7): a child run with ParentScanID
// INHERITS the parent's target model through ProfileLoader - modules see
// the parent's calibrated noise profile from their first request, and
// re-profiling is skipped entirely.

import (
	"context"
	"errors"
	"testing"
)

type fakeProfileStore struct {
	parent *TargetModel
	saves  int
}

func (f *fakeProfileStore) SaveProfile(scanID string, t *TargetModel) error {
	f.saves++
	return nil
}
func (f *fakeProfileStore) LoadProfile(scanID string) (*TargetModel, error) {
	if f.parent != nil {
		return f.parent, nil
	}
	return nil, errors.New("no model")
}

// brainCapture records the model a module saw at run time.
type brainCapture struct {
	seen *TargetModel
}

func (b *brainCapture) Name() string  { return "brain_capture" }
func (b *brainCapture) MinMode() Mode { return ModeSafe }
func (b *brainCapture) Run(ctx context.Context, mc *ModuleContext) error {
	b.seen = mc.Shared.Brain()
	return nil
}

func TestHandoffInheritsTargetModel(t *testing.T) {
	parentModel := &TargetModel{
		Target: "https://demo.test",
		Noise:  NoiseProfile{TimingP50: 0.042, Samples: 5},
	}
	st := &fakeProfileStore{parent: parentModel}
	cap := &brainCapture{}
	eng := &Engine{
		Bus:          &EventBus{},
		Registry:     []Module{cap},
		ProfileStore: st,
	}

	s := DefaultSettings()
	s.Target = "https://demo.test"
	s.Mode = ModeActive
	s.Mission = MissionPentester
	s.ParentScanID = "parent-1"
	s.FocusFindings = []FocusRef{{Fingerprint: "fp-1", Title: "SQLi", Asset: "https://demo.test/x"}}

	res, err := eng.Run(context.Background(), &s)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ParentScanID != "parent-1" {
		t.Errorf("lineage on result: %q, want parent-1", res.ParentScanID)
	}
	// no Brain builder is wired, so the ONLY way a module can see a model
	// is the handoff inheritance
	if cap.seen == nil {
		t.Fatal("module saw no model - inheritance failed")
	}
	if cap.seen.Noise.TimingP50 != 0.042 {
		t.Errorf("inherited model noise mismatch: %+v", cap.seen.Noise)
	}
	// the child persists the inherited model (+ its own additions)
	if st.saves == 0 {
		t.Error("child never persisted the profile")
	}
}

func TestNoHandoffNoModel(t *testing.T) {
	// control: without ParentScanID and without a Brain builder, modules
	// see no model (profiling is the only other source)
	st := &fakeProfileStore{}
	cap := &brainCapture{}
	eng := &Engine{Bus: &EventBus{}, Registry: []Module{cap}, ProfileStore: st}
	s := DefaultSettings()
	s.Target = "https://demo.test"
	s.Mode = ModeSafe
	s.Mission = MissionAnalyst
	if _, err := eng.Run(context.Background(), &s); err != nil {
		t.Fatalf("run: %v", err)
	}
	if cap.seen != nil {
		t.Error("module saw a model without a handoff or a brain builder")
	}
}
