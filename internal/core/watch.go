package core

import (
	"context"
	"log"
	"runtime/debug"
	"sync/atomic"
	"time"
)

// WatchRequests reports the latest request counter to save every interval
// (also refreshing the scan's heartbeat) until ctx ends. Progress events are
// throttled, so it remembers the last seen value. Runs until ctx is done;
// call it in its own goroutine. No-op without a bus/save/interval.
func WatchRequests(ctx context.Context, bus *EventBus, interval time.Duration, save func(int64)) {
	if bus == nil || save == nil || interval <= 0 {
		return
	}
	ch := bus.Subscribe(64)
	var last atomic.Int64

	go func() {
		for {
			select {
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if ev.Kind != EventProgress {
					continue
				}
				switch n := ev.Data["requests"].(type) {
				case int64:
					last.Store(n)
				case int:
					last.Store(int64(n))
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		// never let a panic here kill the whole process
		defer func() {
			if r := recover(); r != nil {
				log.Printf("watch requests panicked: %v\n%s", r, debug.Stack())
			}
		}()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				save(last.Load())
			case <-ctx.Done():
				return
			}
		}
	}()
}
