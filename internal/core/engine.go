package core

import (
	"context"
	"fmt"
	"sync/atomic"
)

// HTTPDoer is the request interface modules use. Satisfied by
// internal/httpclient.Client (built by the CLI, not by core, to avoid an
// import cycle).
type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*Probe, error)
	Get(ctx context.Context, rawURL string, headers map[string]string) (*Probe, error)
}

// Module is one scan check. Modules emit candidates (via ModuleContext);
// the detection pipeline verifies them into findings.
type Module interface {
	Name() string
	MinMode() Mode
	Run(ctx context.Context, mc *ModuleContext) error
}

// ModuleContext is the per-module handle: settings, scope, budget, client.
type ModuleContext struct {
	Settings *ScanSettings
	Scope    *Scope
	Bus      *EventBus
	Shared   *ScanShared
	Client   HTTPDoer
	Module   string
	Finder   FindingSink
	Assets   AssetSink

	requests int64
}

// AssetSink receives discovered assets.
type AssetSink interface {
	AddAsset(ctx context.Context, mc *ModuleContext, a Asset) error
}

// NewModuleContext builds the per-module execution context.
func NewModuleContext(name string, s *ScanSettings, sc *Scope, b *EventBus, sh *ScanShared, c HTTPDoer, f FindingSink, a AssetSink) *ModuleContext {
	return &ModuleContext{Settings: s, Scope: sc, Bus: b, Shared: sh, Client: c, Module: name, Finder: f, Assets: a}
}

// CanRequest checks and consumes one request from the budget.
func (mc *ModuleContext) CanRequest(ctx context.Context) bool {
	if mc.Settings.MaxRequests > 0 && int(atomic.AddInt64(&mc.requests, 1)) > mc.Settings.MaxRequests {
		return false
	}
	return true
}

// Logf publishes a module progress event.
func (mc *ModuleContext) Logf(format string, args ...any) {
	if mc.Bus != nil {
		mc.Bus.Publish(Event{Kind: EventProgress, Module: mc.Module, Message: fmt.Sprintf(format, args...)})
	}
}

// AddAsset records a discovered asset.
func (mc *ModuleContext) AddAsset(ctx context.Context, a Asset) error {
	a.Source = mc.Module
	if mc.Assets != nil {
		return mc.Assets.AddAsset(ctx, mc, a)
	}
	return nil
}

// AddFinding submits a candidate to the verification pipeline.
func (mc *ModuleContext) AddFinding(ctx context.Context, cand *Candidate) error {
	cand.Module = mc.Module
	if cand.ID == "" {
		cand.ID = newUUID()
	}
	if mc.Finder != nil {
		return mc.Finder.AddFinding(ctx, mc, cand)
	}
	return nil
}

// FetchScoped fetches a URL after checking scope. Use for target-host
// requests; third-party lookups (crt.sh, wayback) use the client directly.
func (mc *ModuleContext) FetchScoped(ctx context.Context, url string) (*Probe, error) {
	if !mc.Scope.InScope(url) {
		return nil, ErrOutOfScope
	}
	if !mc.CanRequest(ctx) {
		return nil, fmt.Errorf("request budget exhausted")
	}
	return mc.Client.Get(ctx, url, nil)
}

// Engine orchestrates a scan: registry lookup, mode filtering, parallel
// execution, and event publication.
type Engine struct {
	Registry []Module
	Bus      *EventBus
	Finder   FindingSink
	Assets   AssetSink
	Client   HTTPDoer // shared, rate-limited client for all modules
	ScanID   string
}

// Run executes every module applicable to the settings' mode in parallel,
// bounded by settings.Concurrency.
func (e *Engine) Run(ctx context.Context, settings *ScanSettings) (*ScanResult, error) {
	if err := settings.Valid(); err != nil {
		return nil, err
	}
	scope, err := NewScope(settings.Target, true)
	if err != nil {
		return nil, err
	}
	id := e.ScanID
	if id == "" {
		id = newUUID()
	}
	result := &ScanResult{
		ID:        id,
		Target:    settings.Target,
		Mode:      string(settings.Mode),
		Status:    "running",
		StartedAt: now(),
	}
	e.Bus.Publish(Event{Kind: EventScanStart, ScanID: id, Message: settings.Target})

	allowed := map[string]bool{}
	if len(settings.Modules) > 0 {
		for _, m := range settings.Modules {
			allowed[m] = true
		}
	}

	var mods []Module
	for _, m := range e.Registry {
		if modeRank(m.MinMode()) > modeRank(settings.Mode) {
			continue
		}
		if len(allowed) > 0 && !allowed[m.Name()] {
			continue
		}
		mods = append(mods, m)
	}

	shared := NewScanShared()
	lim := settings.Concurrency
	if lim < 1 {
		lim = 1
	}
	sem := make(chan struct{}, lim)
	done := make(chan struct{}, len(mods))
	for _, m := range mods {
		sem <- struct{}{}
		go func(m Module) {
			defer func() { <-sem; done <- struct{}{} }()
			mc := NewModuleContext(m.Name(), settings, scope, e.Bus, shared, e.Client, e.Finder, e.Assets)
			e.Bus.Publish(Event{Kind: EventModuleStart, ScanID: id, Module: m.Name()})
			if err := m.Run(ctx, mc); err != nil {
				e.Bus.Publish(Event{Kind: EventModuleError, ScanID: id, Module: m.Name(), Message: err.Error()})
			} else {
				e.Bus.Publish(Event{Kind: EventModuleDone, ScanID: id, Module: m.Name()})
			}
		}(m)
	}
	for range mods {
		<-done
	}

	result.Status = "completed"
	result.FinishedAt = now()
	e.Bus.Publish(Event{Kind: EventScanFinish, ScanID: id})
	return result, nil
}

func modeRank(m Mode) int {
	switch m {
	case ModePassive:
		return 0
	case ModeSafe:
		return 1
	case ModeActive:
		return 2
	case ModeAggressive, ModeRoast:
		return 3
	}
	return 99
}
