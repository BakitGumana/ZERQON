package web

// Multi-campaign concurrency (Phase 5.3.go): the console can
// run several v2 campaigns at once. The concurrent-task ceiling is 5; the
// realistic local-model posture is lower (each campaign runs a 5-worker
// team against the same model endpoint), so the cap is env-configurable
// with a conservative default - multi-campaign becomes available without
// silently exploding the model endpoint.
//
// The OOB listener is shared per (domain, addr): canary ids namespace the
// callbacks, so concurrent campaigns each poll their own canaries against
// the one recorder. A fixed listener addr is also an operational win - the
// operator's port-forward (outside port -> listener) stays stable across
// campaigns instead of racing per-run binds.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/oob"
)

// MaxConcurrentCampaigns is the concurrent-task ceiling: above this, concurrent campaigns
// stop being independent (model endpoint saturation, egress boundary
// churn) and start interfering.
const MaxConcurrentCampaigns = 5

// v2CampaignConcurrency reads the cap: ZERQON_V2_CONCURRENT, clamped to
// [1, MaxConcurrentCampaigns], default 2 (two campaigns run comfortably on
// a local endpoint; the env widens it deliberately).
func v2CampaignConcurrency() int {
	raw := strings.TrimSpace(os.Getenv("ZERQON_V2_CONCURRENT"))
	if raw == "" {
		return 2
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 2
	}
	if n < 1 {
		return 1
	}
	if n > MaxConcurrentCampaigns {
		return MaxConcurrentCampaigns
	}
	return n
}

// v2OOBShared is the server's shared out-of-band listeners, keyed by
// "domain|addr". Concurrent campaigns with the same domain SHARE one
// listener (canary ids namespace the hits); a campaign with a different
// domain gets its own. Listeners live for the server's lifetime - the
// operator's port-forward stays stable, and there is no per-run bind race.
type v2OOBShared struct {
	mu        sync.Mutex
	listeners map[string]*oob.Listener
}

// getV2OOB returns the shared listener for (domain, addr), starting it on
// first use. A listener that cannot bind reports the error once and is
// cached as failed - concurrent campaigns must not retry-storm a dead port.
func (v *v2OOBShared) get(domain, addr string) (*oob.Listener, error) {
	if domain == "" {
		return nil, fmt.Errorf("oob: no domain")
	}
	if addr == "" {
		addr = "127.0.0.1:8943"
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.listeners == nil {
		v.listeners = map[string]*oob.Listener{}
	}
	key := domain + "|" + addr
	if l, ok := v.listeners[key]; ok {
		if l == nil {
			return nil, fmt.Errorf("oob: listener for %s failed before", addr)
		}
		return l, nil
	}
	ln := oob.New(addr)
	ln.Domain = domain
	if err := ln.Start(); err != nil {
		v.listeners[key] = nil // cached failure: no retry storm
		return nil, err
	}
	v.listeners[key] = ln
	return ln, nil
}

// v2OOB returns the server's shared listener registry.
func (s *Server) v2OOB() *v2OOBShared {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.v2OOBListeners == nil {
		s.v2OOBListeners = &v2OOBShared{}
	}
	return s.v2OOBListeners
}

// oobForRun wires one campaign's OOB recorder from the shared registry.
// Returns nil when the domain is empty or the listener cannot bind - the
// campaign continues honestly without OOB detection.
func (s *Server) oobForRun(domain, addr string) *oob.Listener {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}
	ln, err := s.v2OOB().get(domain, addr)
	if err != nil {
		return nil
	}
	return ln
}

// campaignSlot is the v2 campaign semaphore, separate from the analysis
// semaphore (agent scans + v1 runs): campaigns are long-lived, and a burst
// of agent scans must not starve a queued campaign (or vice versa).
func (s *Server) campaignSlot() chan struct{} {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.campaignSem == nil {
		s.campaignSem = make(chan struct{}, v2CampaignConcurrency())
	}
	return s.campaignSem
}
