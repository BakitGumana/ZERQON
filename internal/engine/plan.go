package engine

// Scan planning (v4 C, register H-106 --dry-run): resolve what WOULD run
// without sending anything. The dry-run answer to "what will this scan do"
// is the module list in execution order with per-module check counts, the
// resolved ladder/budget, and the verification posture.

import (
	"sort"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// modeRank mirrors core.engine's mode ordering (passive < safe < active <
// aggressive < roast); duplicated here to avoid exporting the internal.
func modeRank(m core.Mode) int {
	switch m {
	case core.ModePassive:
		return 0
	case core.ModeSafe:
		return 1
	case core.ModeActive:
		return 2
	case core.ModeAggressive:
		return 3
	case core.ModeRoast:
		return 4
	default:
		return 1
	}
}

// PlannedModule is one module the scan would run, in execution order.
type PlannedModule struct {
	Name     string `json:"name"`
	Category string `json:"category"` // recon | vuln | template
	MinMode  string `json:"min_mode"`
	Phase    int    `json:"phase"`
	Checks   int    `json:"checks"`
	Summary  string `json:"summary"`
}

// Plan resolves the module list for these settings WITHOUT sending anything.
// Mirrors Engine.Run's selection exactly (mode rank, explicit module filter,
// phase ordering) so a dry-run never lies about what a real run does.
func Plan(settings *core.ScanSettings, registry []core.Module) []PlannedModule {
	allowed := map[string]bool{}
	if len(settings.Modules) > 0 {
		for _, m := range settings.Modules {
			allowed[m] = true
		}
	}
	var out []PlannedModule
	for _, m := range registry {
		if modeRank(m.MinMode()) > modeRank(settings.Mode) {
			continue
		}
		if len(allowed) > 0 && !allowed[m.Name()] {
			continue
		}
		pm := PlannedModule{
			Name:    m.Name(),
			MinMode: string(m.MinMode()),
			Phase:   core.ModulePhase(m),
		}
		if meta, ok := moduleMeta[m.Name()]; ok {
			pm.Category = meta.Category
			pm.Checks = len(meta.Checks)
			pm.Summary = meta.Summary
		} else if _, isTmpl := m.(interface{ TemplateName() string }); isTmpl {
			pm.Category = "template"
		}
		out = append(out, pm)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Phase != out[j].Phase {
			return out[i].Phase < out[j].Phase
		}
		return out[i].Name < out[j].Name
	})
	return out
}
