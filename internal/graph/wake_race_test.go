package graph

import (
	"sync"
	"testing"
)

// A resumed campaign swaps the wake callback while the previous engine's
// background writers may still be notifying. Meaningful under -race.
func TestSetWakeDuringNotify(t *testing.T) {
	s := New(NewMemoryStore())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			s.notify("t")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			s.SetWake(func(string) {})
		}
	}()
	wg.Wait()
}
