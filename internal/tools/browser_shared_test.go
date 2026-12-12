package tools

// Governance C: the browser tool rides the console's shared browser when
// wired, and agent actions are refused (as a RESULT, not an error) while the
// operator's take-over lease is active. The refusal path never boots a
// browser, so these tests are hermetic.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/browserfetch"
)

func sharedTestBrowser(t *testing.T) *browserfetch.SharedBrowser {
	t.Helper()
	sb, err := browserfetch.NewShared(browserfetch.WithLockTimeout(time.Minute))
	if err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	t.Cleanup(sb.Close)
	return sb
}

func TestBrowserToolRefusedDuringOperatorHold(t *testing.T) {
	sb := sharedTestBrowser(t)
	sb.TakeOver("op-alice", "captcha on the login page")
	env := &Env{TaskID: "t", SharedBrowser: sb}

	res, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"navigate","url":"https://example.com"}`))
	if err != nil {
		t.Fatalf("refusal must be a result, not an error: %v", err)
	}
	if !strings.Contains(res.Summary, "refused") || !strings.Contains(res.Summary, "operator holds") {
		t.Fatalf("summary: %s", res.Summary)
	}
	if !strings.Contains(string(res.Output), "ask_operator") {
		t.Fatalf("refusal should point at ask_operator: %s", res.Output)
	}
}

func TestBrowserToolFreeWhenAgentHolds(t *testing.T) {
	sb := sharedTestBrowser(t)
	env := &Env{TaskID: "t", SharedBrowser: sb}
	if err := sb.AgentGuard(); err != nil {
		t.Fatal(err)
	}
	// With the lease free the tool would boot the real browser; that path
	// is covered by the live smoke. Here we only assert the guard allows.
	_ = env
}

func TestBrowserToolWithoutSharedBrowserUnchanged(t *testing.T) {
	// env.SharedBrowser nil → the classic per-call tab path (fails closed
	// without a browser, never a refusal).
	env := &Env{TaskID: "t"}
	res, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"navigate","url":"https://example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	// On a machine WITH a browser this navigates (fine); without one the
	// honest "no browser installed" summary returns. Either way, NOT an
	// operator refusal.
	if strings.Contains(res.Summary, "operator holds") {
		t.Fatal("nil shared browser must not hit the lease path")
	}
}
