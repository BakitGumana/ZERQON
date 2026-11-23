package web

// C3 hub tests: fan-out, ring-buffer replay, redaction, and the WebSocket
// stream end-to-end against a real console server.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// wsURL converts an httptest server URL + path into a ws:// URL (the
// console's per-launch token check accepts an empty token in tests).
func wsURL(base, path string) string {
	return "ws" + strings.TrimPrefix(base, "http") + path
}

func TestAgentHubFanoutAndReplay(t *testing.T) {
	h := newAgentHub()
	a := h.subscribe()
	b := h.subscribe()
	defer h.unsubscribe(a)
	defer h.unsubscribe(b)

	h.publish(agent.AgentEvent{RunID: "s1", RunKind: "scan", Kind: agent.EventThink, Text: "contact hunter@example.com about it"})
	h.publish(agent.AgentEvent{RunID: "s1", RunKind: "scan", Kind: agent.EventProbe, URL: "https://x.test/", Status: 200})

	for _, ch := range []chan agent.AgentEvent{a, b} {
		ev1 := <-ch
		if ev1.Kind != agent.EventThink {
			t.Fatalf("first event %q", ev1.Kind)
		}
		// think lines are PII-redacted before any subscriber sees them
		if strings.Contains(ev1.Text, "hunter@example.com") {
			t.Errorf("think text not redacted: %q", ev1.Text)
		}
		ev2 := <-ch
		if ev2.Kind != agent.EventProbe || ev2.Status != 200 {
			t.Fatalf("second event %+v", ev2)
		}
		if ev2.At == nil {
			t.Error("hub must stamp event time")
		}
	}
	replay := h.replay()
	if len(replay) != 2 || replay[0].Kind != agent.EventThink {
		t.Fatalf("replay: %+v", replay)
	}
	// replay is a copy: mutating it must not corrupt the ring
	replay[0].Kind = "x"
	if h.replay()[0].Kind != agent.EventThink {
		t.Error("ring corrupted through replay")
	}
}

func TestAgentHubSlowSubscriberDrops(t *testing.T) {
	h := newAgentHub()
	slow := h.subscribe() // never drained
	defer h.unsubscribe(slow)
	// more than the channel buffer: must not block or panic
	for i := 0; i < 3000; i++ {
		h.publish(agent.AgentEvent{RunID: "s1", Kind: agent.EventProbe, Step: i})
	}
}

func TestAgentStreamEndpoint(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)

	// events published before connect arrive as replay
	srv.agentHub.publish(agent.AgentEvent{RunID: "scan-pre", RunKind: "scan", Kind: agent.EventProbe, URL: "https://x.test/before", Status: 200})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL(api.URL, "/api/agents/stream"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	readEvent := func() agent.AgentEvent {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v", err)
		}
		var ev agent.AgentEvent
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatalf("ws json: %v", err)
		}
		return ev
	}

	first := readEvent()
	if first.Kind != agent.EventProbe || first.URL != "https://x.test/before" {
		t.Fatalf("replay first event: %+v", first)
	}

	// a live publish after connect arrives on the stream
	srv.agentHub.publish(agent.AgentEvent{RunID: "scan-pre", RunKind: "scan", Kind: agent.EventThink, Text: "thinking out loud"})
	live := readEvent()
	if live.Kind != agent.EventThink || live.Text != "thinking out loud" {
		t.Fatalf("live event: %+v", live)
	}
}
