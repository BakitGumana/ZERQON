package browserfetch

// The lease state machine (governance C): who controls the shared browser,
// auto-expiry, and the refusal contract. These tests never boot a browser -
// the lease paths are pure state; only the render paths touch Chrome.

import (
	"context"
	"errors"
	"testing"
	"time"
)

func newTestShared(t *testing.T, lockTO time.Duration) *SharedBrowser {
	t.Helper()
	s, err := NewShared(WithLockTimeout(lockTO))
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestSharedStartsAgentHeld(t *testing.T) {
	s := newTestShared(t, time.Minute)
	if got := s.State().Holder; got != HolderAgent {
		t.Fatalf("holder = %s, want agent", got)
	}
	if err := s.AgentGuard(); err != nil {
		t.Fatalf("agent guard refused on a free browser: %v", err)
	}
}

func TestTakeOverRefusesAgentActions(t *testing.T) {
	s := newTestShared(t, time.Minute)
	lease := s.TakeOver("op-alice", "captcha appeared")
	if lease.Holder != HolderOperator || lease.HolderName != "op-alice" {
		t.Fatalf("lease after take-over: %+v", lease)
	}
	if err := s.AgentGuard(); !errors.Is(err, ErrOperatorHold) {
		t.Fatalf("agent action allowed during operator hold: %v", err)
	}
	// The agent render path refuses for the same reason.
	if _, _, _, err := s.RenderPage(context.Background(), "https://example.com"); !errors.Is(err, ErrOperatorHold) {
		t.Fatalf("agent render during hold: %v", err)
	}
	// Operator actions are allowed under the lease... but they boot a
	// browser; only verify the LEASE check passes by inspecting leased()
	// indirectly through State.
	if s.State().Holder != HolderOperator {
		t.Fatal("lease lost")
	}
}

func TestHandBackReturnsControl(t *testing.T) {
	s := newTestShared(t, time.Minute)
	s.TakeOver("op", "2FA prompt")
	st := s.HandBack("op")
	if st.Holder != HolderAgent {
		t.Fatalf("holder after hand-back: %s", st.Holder)
	}
	if err := s.AgentGuard(); err != nil {
		t.Fatalf("agent guard refused after hand-back: %v", err)
	}
}

func TestLeaseExpiresAutomatically(t *testing.T) {
	s := newTestShared(t, 60*time.Millisecond)
	s.TakeOver("op", "solve")
	if s.State().Holder != HolderOperator {
		t.Fatal("lease not held")
	}
	time.Sleep(90 * time.Millisecond)
	// Auto-release on read: an expired hold reads as agent.
	if got := s.State().Holder; got != HolderAgent {
		t.Fatalf("expired lease still held by %s", got)
	}
	if err := s.AgentGuard(); err != nil {
		t.Fatalf("agent guard refused after expiry: %v", err)
	}
}

func TestExtendRequiresLease(t *testing.T) {
	s := newTestShared(t, time.Minute)
	if _, err := s.Extend(); !errors.Is(err, ErrNoLease) {
		t.Fatalf("extend without lease: %v", err)
	}
	s.TakeOver("op", "x")
	lease, err := s.Extend()
	if err != nil {
		t.Fatal(err)
	}
	if lease.Expires.Before(time.Now().Add(30 * time.Second)) {
		t.Fatalf("extend did not push the expiry out: %s", lease.Expires)
	}
}

func TestOperatorActionsRequireLease(t *testing.T) {
	s := newTestShared(t, time.Minute)
	// No lease: refused BEFORE any browser boot (safe without Chrome).
	if err := s.OperatorNavigate(context.Background(), "https://example.com"); !errors.Is(err, ErrNoLease) {
		t.Fatalf("navigate without lease: %v", err)
	}
	if err := s.OperatorClick(context.Background(), 10, 10); !errors.Is(err, ErrNoLease) {
		t.Fatalf("click without lease: %v", err)
	}
	if err := s.OperatorType(context.Background(), "hi"); !errors.Is(err, ErrNoLease) {
		t.Fatalf("type without lease: %v", err)
	}
	if err := s.OperatorKey(context.Background(), "Enter"); !errors.Is(err, ErrNoLease) {
		t.Fatalf("key without lease: %v", err)
	}
	if err := s.OperatorScroll(context.Background(), 0, 120); !errors.Is(err, ErrNoLease) {
		t.Fatalf("scroll without lease: %v", err)
	}
	if err := s.OperatorMouse(context.Background(), "down", 10, 10); !errors.Is(err, ErrNoLease) {
		t.Fatalf("mouse without lease: %v", err)
	}
}

func TestActionLogIsBounded(t *testing.T) {
	s := newTestShared(t, time.Minute)
	for i := 0; i < maxLeaseActions+25; i++ {
		s.record("action")
	}
	if got := len(s.State().Actions); got != maxLeaseActions {
		t.Fatalf("action log = %d, want %d", got, maxLeaseActions)
	}
	// The newest entries survive; the oldest were dropped.
	last := s.State().Actions[len(s.State().Actions)-1]
	if last == "action" {
		t.Fatal("entries lost their timestamps")
	}
}

func TestHandBackIdleLeaseIsNoop(t *testing.T) {
	s := newTestShared(t, time.Minute)
	st := s.HandBack("op")
	if st.Holder != HolderAgent {
		t.Fatalf("hand-back on an idle lease changed state: %+v", st)
	}
}

func TestTakeOverCarriesURL(t *testing.T) {
	s := newTestShared(t, time.Minute)
	// The agent's last render URL survives a take-over: the operator lands
	// on the page the agent was looking at.
	s.mu.Lock()
	s.lease.URL = "https://target.example/auth/login"
	s.mu.Unlock()
	lease := s.TakeOver("op", "captcha")
	if lease.URL != "https://target.example/auth/login" {
		t.Fatalf("take-over lost the tab URL: %+v", lease)
	}
	// And hand-back carries it back to the agent.
	st := s.HandBack("op")
	if st.URL != "https://target.example/auth/login" {
		t.Fatalf("hand-back lost the tab URL: %+v", st)
	}
}

// An unbooted persistent session must never hand a nil tab context to
// chromedp (the console live view panicked on its first screenshot tick).
// With a bad browser path the action returns an error instead of panicking.
func TestUnbootedScreenshotReturnsErrorNotPanic(t *testing.T) {
	dir := t.TempDir()
	s := &Session{execPath: dir + "/no-such-browser.exe", timeout: 3 * time.Second}
	defer s.Close()
	if _, _, err := s.CaptureScreenshot(); err == nil {
		t.Fatal("screenshot with a missing browser unexpectedly succeeded")
	}
}
