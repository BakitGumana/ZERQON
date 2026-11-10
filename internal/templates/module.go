package templates

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// TemplateModule adapts a user template into a scan module.
type TemplateModule struct {
	T *Template
}

func (m TemplateModule) Name() string { return "template:" + m.T.ID }

func (m TemplateModule) MinMode() core.Mode {
	if m.T.Mode == "" {
		return core.ModeSafe
	}
	return core.Mode(m.T.Mode)
}

// Run GETs every configured path (bounded) and reports matches as
// deterministic findings — one per matching path.
func (m TemplateModule) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return nil
	}
	t := m.T
	maxPaths := len(t.Paths)
	if maxPaths > 20 {
		maxPaths = 20
	}
	for _, p := range t.Paths[:maxPaths] {
		if !mc.CanRequest(ctx) {
			return nil
		}
		u := strings.TrimRight(base, "/") + p
		resp, err := mc.FetchScoped(ctx, u)
		if err != nil {
			continue // unreachable path: not this template's problem
		}
		if !t.Evaluate(resp) {
			continue
		}
		sev := core.Severity(t.Severity)
		if sev == "" {
			sev = core.SevMedium
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("%s — %s", t.Name, p),
			Severity: sev,
			Asset:    u, URL: u,
			Kind:        "template:" + t.ID,
			Description: orDefault(t.Description, fmt.Sprintf("Template %q matched on %s (status %d).", t.Name, p, resp.Status)),
			Remediation: t.Remediation,
			Prior:       0.8, Deterministic: true,
		}); err != nil {
			return err
		}
	}
	return nil
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
