package web

// System log stream (gap-closure G2.2): a process-wide ring buffer teed off
// the stdlib log output (everything in the codebase logs through log.Printf
// with a "source: message" shape) plus an SSE endpoint the console's Logs
// page tails. Process-level by design - the stream works even when
// PostgreSQL is down, which is exactly when you want it.

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// LogEntry is one ring line, severity-classified for the console's filters.
type LogEntry struct {
	At     time.Time `json:"at"`
	Level  string    `json:"level"`  // info | warn | error
	Source string    `json:"source"` // engine | traffic | guard | … (prefix before the first colon)
	Msg    string    `json:"msg"`
}

// ringCapacity bounds memory: 4096 lines ≈ a busy task's recent history.
const ringCapacity = 4096

// logHub is the process singleton. The stdlib logger writes through it once
// AttachLogHub has run; subscribers receive copies of every entry.
type logHub struct {
	mu      sync.Mutex
	ring    []LogEntry
	subs    map[chan LogEntry]struct{}
	once    sync.Once
	prevOut io.Writer
}

var hub = &logHub{subs: map[chan LogEntry]struct{}{}}

// AttachLogHub tees the stdlib logger into the hub. Idempotent: the second
// call is a no-op (tests build many servers; the ring stays process-wide).
func AttachLogHub() {
	hub.once.Do(func() {
		hub.prevOut = log.Writer()
		var hw hubWriter
		log.SetOutput(io.MultiWriter(hub.prevOut, hw))
	})
}

// hubWriter adapts the hub to io.Writer (log lines include the date/time
// prefix the stdlib logger adds).
type hubWriter struct{}

func (hubWriter) Write(p []byte) (int, error) {
	hub.add(string(p))
	return len(p), nil
}

func (h *logHub) add(line string) {
	e := parseLogLine(line)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring = append(h.ring, e)
	if len(h.ring) > ringCapacity {
		h.ring = h.ring[len(h.ring)-ringCapacity:]
	}
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
			// slow subscriber: drop it; the browser reconnects and resyncs
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// parseLogLine splits "2026/12/08 01:02:03 source: message" into its parts.
// The severity is heuristic: the codebase's log lines are plain text.
func parseLogLine(line string) LogEntry {
	line = strings.TrimRight(line, "\n")
	e := LogEntry{At: time.Now().UTC(), Level: "info", Source: "console", Msg: line}
	// strip the stdlib date/time prefix (with or without microseconds)
	if len(line) > 20 && line[4] == '/' && line[7] == '/' {
		rest := line[20:]
		if len(rest) > 0 && rest[0] == ' ' {
			e.Msg = rest[1:]
		} else {
			e.Msg = rest
		}
	}
	// source = the prefix before the first colon (short, wordish only:
	// letters, digits, hyphens and underscores - "guard", "worker-2", "logx")
	if i := strings.Index(e.Msg, ": "); i > 0 && i <= 16 {
		src := e.Msg[:i]
		if strings.IndexFunc(src, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-'
		}) < 0 {
			e.Source = strings.ToLower(src)
			e.Msg = e.Msg[i+2:]
		}
	}
	lower := strings.ToLower(e.Msg)
	switch {
	case strings.Contains(lower, "panic") || strings.Contains(lower, "fatal") || strings.Contains(lower, "error"):
		e.Level = "error"
	case strings.Contains(lower, "denied") || strings.Contains(lower, "warn") || strings.Contains(lower, "failed") ||
		strings.Contains(lower, "refused") || strings.Contains(lower, "block"):
		e.Level = "warn"
	}
	return e
}

// snapshot returns the ring (oldest first).
func (h *logHub) snapshot() []LogEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]LogEntry, len(h.ring))
	copy(out, h.ring)
	return out
}

func (h *logHub) subscribe() chan LogEntry {
	ch := make(chan LogEntry, 256)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs[ch] = struct{}{}
	return ch
}

func (h *logHub) unsubscribe(ch chan LogEntry) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// registerLogs mounts the stream + snapshot routes on the main mux. These
// are NOT part of the PostgreSQL-gated v2 surface: the log stream answers
// even when the database is down.
func (s *Server) registerLogs(mux *http.ServeMux) {
	AttachLogHub()
	mux.HandleFunc("GET /api/v2/logs", s.v2LogsSnapshot)
	mux.HandleFunc("GET /api/v2/logs/stream", s.v2LogsStream)
}

// v2LogsSnapshot returns the ring for the console's first paint.
func (s *Server) v2LogsSnapshot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, hub.snapshot())
}

// v2LogsStream tails the ring over SSE: a snapshot burst, then live lines.
// Severity/text filtering happens client-side (the volume is bounded).
func (s *Server) v2LogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(e LogEntry) bool {
		b, err := json.Marshal(e)
		if err != nil {
			return true
		}
		if _, err := w.Write(append([]byte("data: "), append(b, '\n', '\n')...)); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	for _, e := range hub.snapshot() {
		if !writeEvent(e) {
			return
		}
	}

	ch := hub.subscribe()
	defer hub.unsubscribe(ch)
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case e, ok := <-ch:
			if !ok { // dropped as a slow subscriber
				return
			}
			if !writeEvent(e) {
				return
			}
		case <-heartbeat.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}
