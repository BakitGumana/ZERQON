package core

import "time"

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
type EventBus struct {
	subscribers []chan Event
}

// Subscribe registers a new subscriber channel with the given buffer size.
func (b *EventBus) Subscribe(buf int) <-chan Event {
	ch := make(chan Event, buf)
	b.subscribers = append(b.subscribers, ch)
	return ch
}

// Publish delivers an event to every subscriber; slow/full channels drop.
func (b *EventBus) Publish(ev Event) {
	ev.Timestamp = time.Now()
	for _, ch := range b.subscribers {
		select {
		case ch <- ev:
		default: // drop rather than stall the scan
		}
	}
}
