package core

// Audit P3: EventBus subscribers must be removable (WS disconnects leave
// no dead channels) and per-subscriber drops must be countable.

import (
	"testing"
	"time"
)

func TestEventBusUnsubscribeStopsDelivery(t *testing.T) {
	bus := &EventBus{}
	ch := bus.Subscribe(8)
	ch2 := bus.Subscribe(8)
	bus.Unsubscribe(ch)
	defer func() {
		bus.Unsubscribe(ch2) // cleanup
	}()

	// after Unsubscribe the closed channel is gone from the bus; publish
	// must NOT panic on it and the live subscriber still receives
	bus.Publish(Event{Kind: EventProgress, Message: "one"})
	select {
	case ev := <-ch2:
		if ev.Message != "one" {
			t.Errorf("wrong event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("live subscriber lost events after another unsubscribed")
	}
	// unsubscribed channel is closed
	if _, ok := <-ch; ok {
		t.Error("unsubscribed channel must be closed")
	}
}

func TestEventBusDropCounting(t *testing.T) {
	bus := &EventBus{}
	ch := bus.Subscribe(1) // tiny buffer: the second publish drops
	bus.Publish(Event{Kind: EventProgress, Message: "a"})
	bus.Publish(Event{Kind: EventProgress, Message: "b"}) // dropped
	if got := bus.Dropped(ch); got != 1 {
		t.Errorf("expected 1 dropped event, got %d", got)
	}
	// drain and check the drop counter does not leak across unsubscribes
	bus.Unsubscribe(ch)
	if got := bus.Dropped(ch); got != 0 {
		t.Errorf("counters must clear on unsubscribe, got %d", got)
	}
}
