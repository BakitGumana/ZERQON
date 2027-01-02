package web

// The retention sweeper (governance D2): captured traffic is sensitive
// (cookies, session material) and grows unbounded. ZERQON_TRAFFIC_RETENTION_
// DAYS sets the window (0 = keep forever, the old behavior); an hourly sweep
// deletes older exchanges EXCEPT the ones bound evidence references - a
// verified finding never loses its proof. `Prune now` runs the same pass on
// demand.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
// (the v2 traffic store); a store or evidence error is logged, never fatal -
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

// maxPruneDays bounds the age an operator can ask for.
const maxPruneDays = 3650

// v2TrafficPrune deletes old captured traffic on demand. The body names the
// age, {"older_than_days": N}, where 0 means everything; without a body the
// configured retention applies. Bound evidence is protected either way.
func (s *Server) v2TrafficPrune(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OlderThanDays *int `json:"older_than_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad JSON body")
		return
	}
	days := trafficRetentionDays()
	if body.OlderThanDays != nil {
		days = *body.OlderThanDays
		if days < 0 || days > maxPruneDays {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("older_than_days must be between 0 and %d", maxPruneDays))
			return
		}
		deps := s.v2()
		if deps == nil || deps.Traffic == nil || deps.Evidence == nil {
			// without the evidence store nothing can tell proof from noise
			s.v2Unavailable(w)
			return
		}
		// A running campaign binds an exchange to its finding after capturing
		// it, so its newest traffic is not protected yet.
		if days == 0 && s.v2RunActive() {
			writeErr(w, http.StatusConflict, "a campaign is running - stop it or wait for it to finish before deleting all traffic")
			return
		}
	} else if days == 0 {
		writeErr(w, http.StatusConflict, "retention is off - name an age, or set ZERQON_TRAFFIC_RETENTION_DAYS")
		return
	}
	n, err := s.pruneTraffic(r.Context(), days)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": n, "retention_days": days})
}

// v2RunActive reports whether any v2 campaign is queued or running - in this
// process OR another one on the same database (a second console, a runner
// split). The in-process job map catches the first; the cross-process run
// lock (runlock.go) catches the rest. A census error fails CLOSED: deleting
// all traffic under an unknown state could wipe a live campaign's unbound
// exchanges, so an uncertain answer refuses the delete.
func (s *Server) v2RunActive() bool {
	jobs := s.v2RunState()
	s.analysisMu.Lock()
	for _, job := range jobs {
		if job != nil && (job.State == "queued" || job.State == "running") {
			s.analysisMu.Unlock()
			return true
		}
	}
	s.analysisMu.Unlock()
	held, err := s.anyRunLockHeld(context.Background())
	if err != nil {
		log.Printf("web: run-lock census failed, treating a campaign as active: %v", err)
		return true
	}
	return held
}
