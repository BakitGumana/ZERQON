package core

import (
	"sync"
	"time"
)

// EventKind enumerates scan lifecycle events. Both the TUI (Phase 7) and
// the WebSocket API (Phase 5) subscribe to the same stream.
type EventKind string

const (
	EventScanStart   EventKind = "scan_start"
	EventScanFinish  EventKind = "scan_finish"
	EventScanError   EventKind = "scan_error"
	EventModuleStart EventKind = "module_start"
	EventModuleDone  EventKind = "module_done"
	EventModuleError EventKind = "module_error"
	EventProgress    EventKind = "progress"  // requests counter tick
	EventCandidate   EventKind = "candidate" // raw detection before verification
	EventFinding     EventKind = "finding"   // verified finding
	EventAsset       EventKind = "asset"     // discovered asset

	// EventReasoning carries one step of a module's reasoning (hypothesis,
	// probe chosen + why, belief update, conclusion, suppression + reason).
	// The console's Reasoning screen renders these as case files.
	EventReasoning EventKind = "reasoning"
	// EventProfile announces the target model was (re)built; data carries
	// the full TargetModel JSON.
	EventProfile EventKind = "profile"
	// EventReachability (v4 C3, H-09/H-15): crawl reachability - discovered
	// parameters vs parameters the scan actually exercised. "No params means
	// no findings, and nothing tells you" is exactly what this event ends.
	EventReachability EventKind = "reachability"

	// EventModulesSnapshot carries the full module-state map. Published
	// periodically so the live rail can self-heal dropped events.
	EventModulesSnapshot EventKind = "modules_snapshot"
)

// Event is one item on the scan event bus.
type Event struct {
	Kind      EventKind      `json:"kind"`
	Module    string         `json:"module"`
	ScanID    string         `json:"scan_id"`
	Message   string         `json:"message"`
	Timestamp time.Time      `json:"timestamp"`
	Data      map[string]any `json:"data,omitempty"` // e.g. finding payload, progress counters
}

// EventBus fans events out to subscribers. Subscribers must drain;
// a slow subscriber results in dropped events, never a blocked scan.
// Subscribe and Publish are called from different goroutines (WS
// handlers vs module workers), so the slice is mutex-guarded.
type EventBus struct {
	mu          sync.Mutex
	subscribers []chan Event
	dropped     map[chan Event]int64 // per-subscriber drop counters (audit P3)
}

// Subscribe registers a new subscriber channel with the given buffer size.
// The channel is returned bidirectional so the owner can Unsubscribe it —
// treat it as receive-only in your code.
func (b *EventBus) Subscribe(buf int) chan Event {
	ch := make(chan Event, buf)
	b.mu.Lock()
	if b.dropped == nil {
		b.dropped = map[chan Event]int64{}
	}
	b.subscribers = append(b.subscribers, ch)
	b.mu.Unlock()
	return ch
}

// Unsubscribe removes a subscriber and closes its channel (audit P3:
// WS disconnects must not leave dead channels on the bus — the dropped
// counter also surfaces how lossy a subscription was).
func (b *EventBus) Unsubscribe(ch chan Event) {
	b.mu.Lock()
	for i, sub := range b.subscribers {
		if sub == ch {
			b.subscribers = append(b.subscribers[:i], b.subscribers[i+1:]...)
			break
		}
	}
	delete(b.dropped, ch)
	b.mu.Unlock()
	close(ch)
}

// Dropped reports how many events were dropped for a subscriber
// (0 when the channel is unknown). Slow-consumer visibility.
func (b *EventBus) Dropped(ch chan Event) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped[ch]
}

// Publish delivers an event to every subscriber; slow/full channels drop
// (counted per subscriber, audit P3).
func (b *EventBus) Publish(ev Event) {
	ev.Timestamp = time.Now()
	b.mu.Lock()
	subs := append([]chan Event(nil), b.subscribers...)
	b.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default: // drop rather than stall the scan — but count it
			b.mu.Lock()
			b.dropped[ch]++
			b.mu.Unlock()
		}
	}
}
