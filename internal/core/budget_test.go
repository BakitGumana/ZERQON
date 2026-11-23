package core

import (
	"context"
	"sync"
	"testing"
)

// counting module: fires n CanRequest checks (simulating probes).
type budgetModule struct {
	name   string
	phase  int
	checks int
}

func (m *budgetModule) Name() string  { return m.name }
func (m *budgetModule) MinMode() Mode { return ModeSafe }
func (m *budgetModule) Phase() int    { return m.phase }
func (m *budgetModule) Run(ctx context.Context, mc *ModuleContext) error {
	for i := 0; i < m.checks; i++ {
		if !mc.CanRequest(ctx) {
			return nil
		}
	}
	return nil
}

// TestScanWideBudget verifies MaxRequests caps the WHOLE scan, not each
// module: N modules each wanting far more than the budget must collectively
// stop at (approximately) the budget.
func TestScanWideBudget(t *testing.T) {
	budget := 50
	settings := DefaultSettings()
	settings.Target = "https://test.local"
	settings.MaxRequests = budget
	settings.Concurrency = 8

	shared := NewScanShared()
	scope, err := NewScope(settings.Target, false, false)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		m := &budgetModule{name: "m", checks: 500}
		mc := NewModuleContext("probe", &settings, scope, &EventBus{}, shared, nil, nil, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.Run(context.Background(), mc)
		}()
	}
	wg.Wait()

	total := shared.TotalRequests()
	if total > int64(budget+10) { // small slack for concurrent overshoot
		t.Fatalf("scan-wide budget exceeded: %d requests (budget %d)", total, budget)
	}
	if total < int64(budget/2) {
		t.Fatalf("budget should be usable, only %d requests made", total)
	}
}
