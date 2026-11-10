package engine_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// countingModule is a test double that records it ran.
type countingModule struct {
	name  string
	mode  core.Mode
	ran   *int
	asset bool
}

func (c countingModule) Name() string       { return c.name }
func (c countingModule) MinMode() core.Mode { return c.mode }
func (c countingModule) Run(ctx context.Context, mc *core.ModuleContext) error {
	*c.ran++
	if c.asset {
		return mc.AddAsset(ctx, core.Asset{Value: "x." + c.name, AssetType: "subdomain"})
	}
	return nil
}

func TestEngineRunsMatchingModes(t *testing.T) {
	var passiveRuns, activeRuns int
	eng := &core.Engine{
		Bus: &core.EventBus{},
		Registry: []core.Module{
			countingModule{name: "passive_mod", mode: core.ModePassive, ran: &passiveRuns},
			countingModule{name: "active_mod", mode: core.ModeActive, ran: &activeRuns, asset: true},
		},
	}
	s := core.DefaultSettings()
	s.Target = "example.com"
	s.Mode = core.ModeSafe

	res, err := eng.Run(context.Background(), &s)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "completed" || res.ID == "" {
		t.Errorf("bad result: %+v", res)
	}
	if passiveRuns != 1 {
		t.Errorf("passive module should run in safe mode, ran=%d", passiveRuns)
	}
	if activeRuns != 0 {
		t.Errorf("active module must NOT run in safe mode, ran=%d", activeRuns)
	}
}

func TestEnginePersistsAssets(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng := &core.Engine{
		Bus:      &core.EventBus{},
		Registry: []core.Module{countingModule{name: "recon", mode: core.ModePassive, ran: new(int), asset: true}},
		Assets:   &assetSink{store: st, scanID: "44444444-4444-4444-4444-444444444444"},
	}
	s := core.DefaultSettings()
	s.Target = "example.com"
	if _, err := eng.Run(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
}

type assetSink struct {
	store  *storage.Store
	scanID string
}

func (a *assetSink) AddAsset(ctx context.Context, mc *core.ModuleContext, asset core.Asset) error {
	return a.store.AddAsset(a.scanID, asset)
}
