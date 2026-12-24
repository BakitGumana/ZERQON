package web

// agentHub (v3 C3): fans agent transcript events out to every connected
// Mission Control terminal and keeps a small ring buffer so a freshly
// opened terminal replays instantly instead of waiting for history from
// the store. One hub serves all runs (scan + crawl agents); clients
// filter by run. Think/skip text passes through PII redaction before it
// reaches any subscriber.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

const agentRingSize = 500

type agentHub struct {
	mu   sync.Mutex
	subs map[chan agent.AgentEvent]struct{}
	ring []agent.AgentEvent
}

func newAgentHub() *agentHub {
	return &agentHub{subs: map[chan agent.AgentEvent]struct{}{}}
}

// publish stamps, redacts and fans out one event; slow subscribers drop
// the event (the terminal catches up from the store, never blocks a run).
func (h *agentHub) publish(ev agent.AgentEvent) {
	now := time.Now()
	ev.At = &now
	ev.Text = detection.RedactPII(ev.Text)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring = append(h.ring, ev)
	if len(h.ring) > agentRingSize {
		h.ring = h.ring[len(h.ring)-agentRingSize:]
	}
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

// attach registers a live feed and snapshots the ring under the SAME lock,
// so no event can slip between replay and subscription (exactly-once).
func (h *agentHub) attach() (chan agent.AgentEvent, []agent.AgentEvent) {
	ch := make(chan agent.AgentEvent, 256)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs[ch] = struct{}{}
	out := make([]agent.AgentEvent, len(h.ring))
	copy(out, h.ring)
	return ch, out
}

func (h *agentHub) unsubscribe(ch chan agent.AgentEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, ch)
}

// replay returns the ring buffer (newest last) for the connect handshake.
func (h *agentHub) replay() []agent.AgentEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]agent.AgentEvent, len(h.ring))
	copy(out, h.ring)
	return out
}

// pinAgent steers a running scan agent: the listed URL fragments are
// pinned to the front of its live frontier. POST /api/scans/{id}/agent/pin.
func (s *Server) pinAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.analysisMu.Lock()
	job := s.agentRuns[id]
	s.analysisMu.Unlock()
	if job == nil || job.fr == nil {
		writeErr(w, http.StatusConflict, "no agent run for this scan")
		return
	}
	var body struct {
		URLs []string `json:"urls"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	n := job.fr.Pin(body.URLs)
	writeJSON(w, http.StatusOK, map[string]int{"pinned": n, "queued": job.fr.Len()})
}

// agentObjective live-edits a running scan agent's objective. The loop
// reads it through the shared pointer on every model call.
// POST /api/scans/{id}/agent/objective.
func (s *Server) agentObjective(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.analysisMu.Lock()
	job := s.agentRuns[id]
	s.analysisMu.Unlock()
	if job == nil || job.objective == nil {
		writeErr(w, http.StatusConflict, "no agent run for this scan")
		return
	}
	var body struct {
		Objective string `json:"objective"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	*job.objective = strings.TrimSpace(body.Objective)
	writeJSON(w, http.StatusOK, map[string]string{"objective": *job.objective})
}

// agentStream upgrades to WebSocket and streams the live agent transcript:
// ring-buffer replay first, then live events. GET /api/agents/stream.
func (s *Server) agentStream(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

	// coder/websocket: Ping waits for a pong that only a read call can
	// process - drain (and discard) to keep control frames flowing.
	conn.SetReadLimit(512)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("ws drain panicked: %v\n%s", rec, debug.Stack())
			}
		}()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}()

	write := func(ev agent.AgentEvent) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true // one bad event must not kill the stream
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		return conn.Write(ctx, websocket.MessageText, b) == nil
	}
	// attach before writing the replay: the subscription and the ring
	// snapshot are one atomic step, so a publish cannot fall in between
	ch, replay := s.agentHub.attach()
	defer s.agentHub.unsubscribe(ch)
	for _, ev := range replay {
		if !write(ev) {
			return
		}
	}

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case ev := <-ch:
			if !write(ev) {
				return
			}
		case <-tick.C:
			if err := conn.Ping(r.Context()); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}
