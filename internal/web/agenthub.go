package web

// agentHub (v3 C3): fans agent transcript events out to every connected
// subscriber. One hub serves all runs (scan + crawl agents + exploiter);
// clients filter by run. Think/skip text passes through PII redaction before
// it reaches any subscriber. Consumers: the Logs stream (logs.go) subscribes
// for the live feed; producers are the scan/crawl agents and the exploiter
// bridge. (The Mission Control WebSocket + its ring-buffer replay were
// removed with the standalone AI-loop screen.)

import (
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/agent"
	"github.com/BakitGumana/zerqon/internal/detection"
)

type agentHub struct {
	mu   sync.Mutex
	subs map[chan agent.AgentEvent]struct{}
}

func newAgentHub() *agentHub {
	return &agentHub{subs: map[chan agent.AgentEvent]struct{}{}}
}

// publish stamps, redacts and fans out one event to live subscribers; a slow
// subscriber drops the event (it catches up from the store, never blocks a run).
func (h *agentHub) publish(ev agent.AgentEvent) {
	now := time.Now()
	ev.At = &now
	ev.Text = detection.RedactPII(ev.Text)
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default: // subscriber lagging: drop rather than block the agent
		}
	}
}

// subscribe registers a live feed; the channel is buffered.
func (h *agentHub) subscribe() chan agent.AgentEvent {
	ch := make(chan agent.AgentEvent, 256)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs[ch] = struct{}{}
	return ch
}

func (h *agentHub) unsubscribe(ch chan agent.AgentEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, ch)
}
