package core

// Missions (Session 7): what the brain should DO, chosen in the UI,
// replacing the raw aggression ladder as the user-facing choice. The
// ladder does not die — it is demoted to an internal detail: every
// module still gates on MinMode, and a mission RESOLVES to a ladder
// mode + budget multiplier + emphasis + authorization requirements.
//
//	recon     — map only, zero probing (passive modules)
//	analyst   — find and verify, honest verdicts (the default)
//	pentester — proof of impact: chains + read-only extraction evidence
//	auditor   — everything, maximum coverage, audit-completeness tracking

import "fmt"

type Mission string

const (
	MissionRecon     Mission = "recon"
	MissionAnalyst   Mission = "analyst"
	MissionPentester Mission = "pentester"
	MissionAuditor   Mission = "auditor"
)

// ConfirmPhrase is the typed confirmation the pentester mission requires
// (UI field + server enforcement): authorization must be deliberate.
const ConfirmPhrase = "I have permission"

type MissionSpec struct {
	Mission Mission
	Ladder  Mode // internal module-gating mode
	// BudgetMul multiplies the default request/page budgets when the
	// caller left them unset (0 in the API body).
	BudgetMul float64
	// Emphasis names the modules that LEAD this mission (ordering hint;
	// the engine still runs everything the ladder allows).
	Emphasis []string
	// RequiresConfirmation marks the exploitation mission: the API
	// refuses it without permission AND the typed confirm phrase.
	RequiresConfirmation bool
	Description          string
}

// MissionSpecs returns the mission table. Order matters for UI pickers:
// recon, analyst, pentester, auditor.
func MissionSpecs() []MissionSpec {
	return []MissionSpec{
		{
			Mission: MissionRecon, Ladder: ModePassive, BudgetMul: 0.25,
			Emphasis:    []string{"crawl", "dns", "tech", "js_analysis", "secrets"},
			Description: "Map only — assets, JS intel, stack, extracted inventory. Zero probing.",
		},
		{
			Mission: MissionAnalyst, Ladder: ModeSafe, BudgetMul: 1.0,
			Emphasis:    []string{"injection", "idor", "headers", "auth_matrix"},
			Description: "Find and verify — honest verdicts, baseline-diffed, no exploitation emphasis.",
		},
		{
			Mission: MissionPentester, Ladder: ModeActive, BudgetMul: 1.2,
			Emphasis:             []string{"injection", "idor", "auth_matrix", "ssrf", "ssti", "biz_logic"},
			RequiresConfirmation: true,
			Description:          "Proof of impact — chains, breach paths, read-only extraction evidence.",
		},
		{
			Mission: MissionAuditor, Ladder: ModeAggressive, BudgetMul: 2.0,
			Emphasis:    []string{},
			Description: "Everything — full crawl, every module, maximum coverage with completeness tracking.",
		},
	}
}

// ParseMission resolves a UI string; ok=false for unknown missions.
func ParseMission(s string) (Mission, bool) {
	switch Mission(s) {
	case MissionRecon, MissionAnalyst, MissionPentester, MissionAuditor:
		return Mission(s), true
	}
	return "", false
}

// Spec returns the table row for a known mission.
func (m Mission) Spec() (MissionSpec, error) {
	for _, s := range MissionSpecs() {
		if s.Mission == m {
			return s, nil
		}
	}
	return MissionSpec{}, fmt.Errorf("unknown mission %q", string(m))
}

// MissionFromMode maps a LEGACY ladder mode (old scans, old API bodies,
// CLI runs) to the nearest mission so history stays meaningful.
func MissionFromMode(mode Mode) Mission {
	switch mode {
	case ModePassive:
		return MissionRecon
	case ModeSafe, "":
		return MissionAnalyst
	case ModeActive:
		return MissionPentester
	case ModeAggressive, ModeRoast:
		return MissionAuditor
	}
	return MissionAnalyst
}

// ApplyMission resolves a mission onto settings: the ladder mode is set,
// and budgets scale when the caller left them at the defaults.
func (s *ScanSettings) ApplyMission(m Mission) error {
	spec, err := m.Spec()
	if err != nil {
		return err
	}
	s.Mission = m
	s.Mode = spec.Ladder
	// scale only UNSET budgets: explicit caller budgets always win
	if s.MaxRequests == DefaultSettings().MaxRequests {
		s.MaxRequests = int(float64(s.MaxRequests) * spec.BudgetMul)
	}
	if s.MaxPages == DefaultSettings().MaxPages {
		s.MaxPages = int(float64(s.MaxPages) * spec.BudgetMul)
	}
	return nil
}
