package web

// Phase B widening: the chat tier's tool env. SharedBrowser wiring, a
// chat-scoped task dir, and the rewrite-rule passthrough that only lets
// ENABLED rules reach the replay tool (the same contract the campaign
// runtime wires).

import (
	"context"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func TestChatEnvWiring(t *testing.T) {
	s := New(nil, "")
	deps := &V2Deps{}
	env := chatEnv(s, deps, &storage.ChatSession{ID: "sess 1/2"})
	if env.TaskID != "chat-sess_1_2" {
		t.Fatalf("task id = %q, want the session id sanitized", env.TaskID)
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
	env := chatEnv(nil, deps, &storage.ChatSession{ID: "s1"})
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
