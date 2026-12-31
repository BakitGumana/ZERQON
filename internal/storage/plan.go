package storage

// The advisory next-step plan (phase 4) rides in the scan's metadata JSON
// under the key "ai_plan": one key, one write, no schema migration, and
// clearing it never touches findings.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BakitGumana/zerqon/internal/core"
)

// planKey is the metadata slot for the advisory plan.
const planKey = "ai_plan"

// PutScanPlan upserts the plan into the scan metadata.
func (s *Store) PutScanPlan(scanID string, p *core.NextStepPlan) error {
	if p == nil {
		return fmt.Errorf("storage: plan: nil plan")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("storage: plan: encode: %w", err)
	}
	return s.UpdateScanMetadata(scanID, map[string]string{planKey: string(b)})
}

// GetScanPlan returns the stored plan, or nil when there is none.
func (s *Store) GetScanPlan(scanID string) (*core.NextStepPlan, error) {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(metadata, '{}') FROM scans WHERE id = ?`, scanID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	meta := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return nil, nil // unreadable metadata must not break the console
	}
	p := meta[planKey]
	if p == "" {
		return nil, nil
	}
	var plan core.NextStepPlan
	if err := json.Unmarshal([]byte(p), &plan); err != nil {
		return nil, nil // torn value: treated as "no plan"
	}
	return &plan, nil
}

// DeleteScanPlan clears the plan (metadata merge with an empty value).
func (s *Store) DeleteScanPlan(scanID string) error {
	return s.UpdateScanMetadata(scanID, map[string]string{planKey: ""})
}

// narrativeKey is the metadata slot for the advisory AI report narrative.
const narrativeKey = "ai_narrative"

// PutScanNarrative upserts the narrative into the scan metadata.
func (s *Store) PutScanNarrative(scanID string, n *core.AINarrative) error {
	if n == nil {
		return fmt.Errorf("storage: narrative: nil narrative")
	}
	b, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("storage: narrative: encode: %w", err)
	}
	return s.UpdateScanMetadata(scanID, map[string]string{narrativeKey: string(b)})
}

// GetScanNarrative returns the stored narrative, or nil when there is none.
func (s *Store) GetScanNarrative(scanID string) (*core.AINarrative, error) {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(metadata, '{}') FROM scans WHERE id = ?`, scanID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	meta := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return nil, nil // unreadable metadata must not break the console
	}
	v := meta[narrativeKey]
	if v == "" {
		return nil, nil
	}
	var n core.AINarrative
	if err := json.Unmarshal([]byte(v), &n); err != nil {
		return nil, nil // torn value: treated as "no narrative"
	}
	return &n, nil
}

// DeleteScanNarrative clears the narrative (metadata merge with empty).
func (s *Store) DeleteScanNarrative(scanID string) error {
	return s.UpdateScanMetadata(scanID, map[string]string{narrativeKey: ""})
}

// chainKey is the metadata slot for the advisory AI attack-chain analysis.
const chainKey = "ai_chain"

// PutScanChain upserts the attack-chain analysis into the scan metadata.
func (s *Store) PutScanChain(scanID string, c *core.AIChain) error {
	if c == nil {
		return fmt.Errorf("storage: chain: nil chain")
	}
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("storage: chain: encode: %w", err)
	}
	return s.UpdateScanMetadata(scanID, map[string]string{chainKey: string(b)})
}

// GetScanChain returns the stored attack-chain analysis, or nil when none.
func (s *Store) GetScanChain(scanID string) (*core.AIChain, error) {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(metadata, '{}') FROM scans WHERE id = ?`, scanID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	meta := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return nil, nil
	}
	v := meta[chainKey]
	if v == "" {
		return nil, nil
	}
	var c core.AIChain
	if err := json.Unmarshal([]byte(v), &c); err != nil {
		return nil, nil
	}
	return &c, nil
}
