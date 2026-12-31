package web

// Operator inputs of a console campaign: signed scope, time box, import and
// engagement memory. internal/campaign checks them exactly as the CLI does.

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/BakitGumana/zerqon/internal/campaign"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/memory"
)

// maxRunBody leaves room for a HAR capture or an OpenAPI document.
const maxRunBody = 32 << 20

type v2CampaignInputs struct {
	// File contents. Present but empty is an error: an empty scope file must
	// not start an unscoped campaign.
	ScopeFile  *string `json:"scope_file,omitempty"`
	ImportFile *string `json:"import_file,omitempty"`

	AllowUnsignedScope bool   `json:"allow_unsigned_scope,omitempty"`
	Window             string `json:"window,omitempty"`    // "Mon-Fri 22:00-04:00"
	WindowTZ           string `json:"window_tz,omitempty"` // IANA; empty = the server's zone
	StopAt             string `json:"stop_at,omitempty"`   // duration or time
	StopOnSeverity     string `json:"stop_on_severity,omitempty"`
	// UseMemory briefs the planner with, and saves confirmed findings to,
	// this machine's engagement memory. Off by default: memory is keyed by
	// host only, so it crosses workspaces.
	UseMemory bool `json:"use_memory,omitempty"`
}

func (b v2CampaignInputs) load(target string) (*campaign.Inputs, error) {
	o := campaign.Options{
		AllowUnsigned: b.AllowUnsignedScope,
		Window:        b.Window, WindowTZ: b.WindowTZ,
		StopAt: b.StopAt, StopSeverity: b.StopOnSeverity,
	}
	if b.ScopeFile != nil {
		if o.Scope = []byte(*b.ScopeFile); len(o.Scope) == 0 {
			return nil, errors.New("the scope file is empty")
		}
	}
	if b.ImportFile != nil {
		if o.Import = []byte(*b.ImportFile); len(o.Import) == 0 {
			return nil, errors.New("the import file is empty")
		}
	}
	if b.UseMemory {
		o.MemoryDir = memory.DefaultDir()
	}
	return campaign.Load(target, o, time.Now())
}

// rememberCampaign saves confirmed findings for the next campaign on this
// host. Best effort: it never changes the run's outcome.
func (s *Server) rememberCampaign(in *campaign.Inputs, taskID string) {
	var finds []core.Finding
	if s.Store != nil {
		rows, err := s.Store.ListFindings(taskID)
		if err != nil {
			log.Printf("memory: %s: %v", taskID, err)
		}
		for i := range rows {
			finds = append(finds, rows[i].Finding)
		}
	}
	if deps := s.v2(); deps != nil && deps.Evidence != nil {
		rows, err := deps.Evidence.ListFindings(context.Background(), taskID, 200)
		if err != nil {
			log.Printf("memory: %s: %v", taskID, err)
		}
		for _, f := range rows {
			if f.Verdict == evidence.VerdictVerified {
				finds = append(finds, core.Finding{Title: f.Title, Severity: core.Severity(f.Severity), Verdict: core.VerdictVulnerable})
			}
		}
	}
	if _, err := in.Remember(finds, taskID, time.Now()); err != nil {
		log.Printf("memory: %s not updated: %v", taskID, err)
	}
}
