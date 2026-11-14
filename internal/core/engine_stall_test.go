package core

import (
	"context"
	"testing"
	"time"
)

// stallModule ignores cancellation entirely - the worst-case module.
type stallModule struct {
	name  string
	block chan struct{}
}

func (m *stallModule) Name() string  { return m.name }
func (m *stallModule) MinMode() Mode { return ModePassive }
func (m *stallModule) Run(ctx context.Context, mc *ModuleContext) error {
	<-m.block // never closed: simulates a wedged browser/network call
	return nil
}

// TestEngineAbandonsStalledModuleOnStop: pressing Stop must settle the scan
// within the stop grace even when a module ignores cancellation.
func TestEngineAbandonsStalledModuleOnStop(t *testing.T) {
	settings := DefaultSettings()
	settings.Target = "https://test.local"
	settings.Concurrency = 2
	eng := &Engine{
		Registry:  []Module{&stallModule{name: "stall", block: make(chan struct{})}},
		Bus:       &EventBus{},
		StopGrace: 150 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel() // user pressed Stop
	}()

	start := time.Now()
	res, err := eng.Run(ctx, &settings)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "cancelled" {
		t.Fatalf("status = %q, want cancelled", res.Status)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("stop took %v - stalled module was not abandoned", took)
	}
}

// TestEngineAbandonsStalledModuleOnDeadline: even without Stop, a module
// that never returns must not hold the scan forever.
func TestEngineAbandonsStalledModuleOnDeadline(t *testing.T) {
	settings := DefaultSettings()
	settings.Target = "https://test.local"
	settings.Concurrency = 2
	eng := &Engine{
		Registry:       []Module{&stallModule{name: "stall", block: make(chan struct{})}},
		Bus:            &EventBus{},
		ModuleDeadline: 200 * time.Millisecond,
	}

	start := time.Now()
	res, err := eng.Run(context.Background(), &settings)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("scan took %v - deadline did not abandon the stalled module", took)
	}
	if res.Status != "completed" {
		t.Fatalf("status = %q, want completed", res.Status)
	}
}
