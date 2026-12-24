package orchestrator

// The engine's live egress handle: what the console's revoke/deny
// endpoints resolve through, and the nil-safety around an absent boundary.

import "testing"

type fakeEgressCtl struct{ revoked, denied, allowed []string }

func (f *fakeEgressCtl) RevokeAllowed(e string) error { f.revoked = append(f.revoked, e); return nil }
func (f *fakeEgressCtl) AddDenied(e string) error     { f.denied = append(f.denied, e); return nil }
func (f *fakeEgressCtl) AllowEgress(e string) error   { f.allowed = append(f.allowed, e); return nil }
func (f *fakeEgressCtl) Allowlist() []string          { return []string{"a.test"} }

func TestEngineExposesEgressControl(t *testing.T) {
	ctl := &fakeEgressCtl{}
	eng := &Engine{deps: Deps{Egress: ctl}}
	if eng.EgressControl() != ctl {
		t.Fatal("engine must expose the wired boundary handle")
	}
	if (&Engine{}).EgressControl() != nil {
		t.Fatal("no boundary wired: the handle must be nil so the endpoints refuse")
	}
	var nilEngine *Engine
	if nilEngine.EgressControl() != nil {
		t.Fatal("nil engine must be nil-safe")
	}
	// The sandbox runner satisfies the interface (compile-time via the
	// Deps field's type); the enforce_test.go posture tests cover its
	// ErrNoEgress behavior.
}
