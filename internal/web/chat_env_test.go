package web

// Phase B widening: the chat tier's tool env. SharedBrowser wiring, a
// chat-scoped task dir, and the rewrite-rule passthrough that only lets
// ENABLED rules reach the replay tool (the same contract the campaign
// runtime wires).

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

func TestChatEnvWiring(t *testing.T) {
	s := New(nil, "")
	deps := &V2Deps{}
	env, _ := chatEnv(s, deps, &storage.ChatSession{ID: "sess 1/2"}, nil)
	// TaskID stays EMPTY (invariant 0007): the traffic index's task_id is
	// a tasks-table uuid, chat traffic records as NULL - a synthetic
	// "chat-<id>" broke the uuid cast and killed every http capture.
	if env.TaskID != "" {
		t.Fatalf("task id = %q, want empty (chat traffic is taskless)", env.TaskID)
	}
	// Task dir: chat-scoped, under the sandbox root, sanitized the same
	// way (POSIX separators - it is a container mount path, not a host one).
	if want := "data/sandbox/tasks/chat-sess_1_2"; env.TaskDir != want {
		t.Fatalf("task dir = %q, want %q", env.TaskDir, want)
	}
	// SharedBrowser: pass-through of the console's instance (whatever this
	// machine has - the singleton is created lazily, so the value itself
	// is environment-dependent; the wiring is what the test pins).
	if env.SharedBrowser != s.exposeSharedBrowser() {
		t.Fatal("chat env must ride the console's shared browser instance")
	}
	// No rewrites store: the closure stays nil (replays stay verbatim).
	if env.Rewrites != nil {
		t.Fatal("rewrites closure wired without a store")
	}
	// The traffic store rides through when the deps carry one.
	if env.Traffic != nil {
		t.Fatal("bare deps must not fabricate a traffic store")
	}
}

func TestChatEnvSessionCreds(t *testing.T) {
	// C8 parity with the exploiter: the operator's per-turn credentials
	// ride the env's request tools (http, browser) - memory-only, never
	// the store.
	s := New(nil, "")
	creds := &tools.SessionCreds{CookieA: "session=abc123", Bearer: "tok"}
	env, _ := chatEnv(s, &V2Deps{}, &storage.ChatSession{ID: "s1"}, creds)
	if env.Session != creds || env.Session.CookieA != "session=abc123" {
		t.Fatalf("session creds not wired: %+v", env.Session)
	}
	// nil creds stay nil (an unauthenticated turn is the honest default).
	env, _ = chatEnv(s, &V2Deps{}, &storage.ChatSession{ID: "s1"}, nil)
	if env.Session != nil {
		t.Fatalf("nil creds fabricated: %+v", env.Session)
	}
}

func TestChatEnvRewritesEnabledOnly(t *testing.T) {
	deps := &V2Deps{Rewrites: storage.NewRewriteMemoryStore()}
	if _, err := deps.Rewrites.CreateRewrite(context.Background(), &traffic.RewriteRule{
		ID: "on", Name: "on", Enabled: true, Action: "set-header", Header: "X-A", Value: "1",
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := deps.Rewrites.CreateRewrite(context.Background(), &traffic.RewriteRule{
		ID: "off", Name: "off", Enabled: false, Action: "set-header", Header: "X-B", Value: "1",
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	env, _ := chatEnv(nil, deps, &storage.ChatSession{ID: "s1"}, nil)
	if env.Rewrites == nil {
		t.Fatal("rewrites closure not wired")
	}
	rules, err := env.Rewrites(context.Background())
	if err != nil {
		t.Fatalf("rewrites: %v", err)
	}
	if len(rules) != 1 || rules[0].Name != "on" {
		t.Fatalf("enabled filter broken: %+v", rules)
	}
}

// Chat has no fixed target, so its session stays usable on any host, but the
// guard must still be there.
func TestChatEnvIsGuarded(t *testing.T) {
	env, err := chatEnv(nil, &V2Deps{}, &storage.ChatSession{ID: "s1"}, nil)
	if err != nil || env.HTTPClient == nil || env.SessionHosts != nil {
		t.Fatalf("chat network posture: %v client=%v hosts=%v", err, env.HTTPClient, env.SessionHosts)
	}
	resp, err := env.HTTPClient.Get("http://169.254.169.254/")
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("metadata must be refused by the guard, got %v", err)
	}
}
