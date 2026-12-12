package web

// The retention sweeper (governance D2): captured traffic is sensitive
// (cookies, session material) and grows unbounded. ZERQON_TRAFFIC_RETENTION_
// DAYS sets the window (0 = keep forever, the old behavior); an hourly sweep
// deletes older exchanges EXCEPT the ones bound evidence references — a
// verified finding never loses its proof. `Prune now` runs the same pass on
// demand.

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// trafficRetentionDays reads ZERQON_TRAFFIC_RETENTION_DAYS. 0 = forever.
func trafficRetentionDays() int {
	v := strings.TrimSpace(os.Getenv("ZERQON_TRAFFIC_RETENTION_DAYS"))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// StartRetentionSweeper launches the hourly prune loop. PostgreSQL only
// (the v2 traffic store); a store or evidence error is logged, never fatal —
// the next tick retries.
func (s *Server) StartRetentionSweeper() {
	days := trafficRetentionDays()
	if days == 0 || s.V2 == nil || s.V2.Traffic == nil || s.V2.Evidence == nil {
		return
	}
	log.Printf("retention: traffic older than %d day(s) will be pruned hourly (bound evidence protected)", days)
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			n, err := s.pruneTraffic(ctx, days)
			cancel()
			if err != nil {
				log.Printf("retention: prune: %v", err)
				continue
			}
			if n > 0 {
				log.Printf("retention: pruned %d exchange(s) older than %d day(s)", n, days)
			}
		}
	}()
}

// pruneTraffic runs one retention pass and returns the removed count.
func (s *Server) pruneTraffic(ctx context.Context, days int) (int, error) {
	deps := s.v2()
	if deps == nil || deps.Traffic == nil {
		return 0, nil
	}
	keep := func(id string) bool { return false }
	if deps.Evidence != nil {
		bound, err := deps.Evidence.BoundTrafficIDs(ctx)
		if err != nil {
			return 0, err
		}
		keep = func(id string) bool { return bound[id] }
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	return deps.Traffic.Prune(ctx, cutoff, keep)
}

// v2TrafficPrune is the operator's "Prune now": the same pass the sweeper
// runs, on demand.
func (s *Server) v2TrafficPrune(w http.ResponseWriter, r *http.Request) {
	days := trafficRetentionDays()
	if days == 0 {
		writeErr(w, http.StatusConflict, "retention is off — set ZERQON_TRAFFIC_RETENTION_DAYS to enable pruning")
		return
	}
	n, err := s.pruneTraffic(r.Context(), days)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": n, "retention_days": days})
}
