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
}

// Subscribe registers a new subscriber channel with the given buffer size.
func (b *EventBus) Subscribe(buf int) <-chan Event {
	ch := make(chan Event, buf)
	b.mu.Lock()
	b.subscribers = append(b.subscribers, ch)
	b.mu.Unlock()
	return ch
}

// Publish delivers an event to every subscriber; slow/full channels drop.
func (b *EventBus) Publish(ev Event) {
	ev.Timestamp = time.Now()
	b.mu.Lock()
	subs := append([]chan Event(nil), b.subscribers...)
	b.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default: // drop rather than stall the scan
		}
	}
}
