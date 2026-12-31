package web

// C3 hub tests: fan-out and redaction to live subscribers.

import (
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/agent"
)

func TestAgentHubFanout(t *testing.T) {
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
