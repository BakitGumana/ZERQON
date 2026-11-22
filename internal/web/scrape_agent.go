package web

// Crawl-agent endpoints (phase 6a-2): the AI picks which pages the scraper
// fetches next. Read-only GETs through the scraper's pipeline, same-host
// only, capped, permission-gated, stoppable, fully transcripted.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// crawlJob is the live status of one crawl run.
type crawlJob struct {
	ScrapeID   string             `json:"scrape_id"`
	State      string             `json:"state"` // queued | running | done | error | cancelled
	Model      string             `json:"model,omitempty"`
	MaxSteps   int                `json:"max_steps"`
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at,omitempty"`
	Result     *agent.CrawlResult `json:"result,omitempty"`
	Error      string             `json:"error,omitempty"`

	cancel context.CancelFunc
}

// postScrapeAgent handles POST /api/scrapes/{id}/agent.
func (s *Server) postScrapeAgent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MaxSteps   int  `json:"max_steps"`
		Permission bool `json:"permission"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchCrawl(r.PathValue("id"), body.MaxSteps, body.Permission)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

// launchCrawl validates, registers and starts one crawl run.
func (s *Server) launchCrawl(scrapeID string, maxSteps int, permission bool) (*crawlJob, error) {
	scrape, err := s.Store.GetScrape(scrapeID)
	if err != nil {
		if errors.Is(err, storage.ErrScrapeNotFound) {
			return nil, &analysisError{http.StatusNotFound, "scrape not found"}
		}
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	if !cfg.Enabled {
		return nil, &analysisError{http.StatusConflict, "local AI is disabled — enable it in Settings → Local AI first"}
	}
	if !cfg.Features.Agent {
		return nil, &analysisError{http.StatusConflict, "the AI agent is off — enable it under Settings → Local AI → What it may do"}
	}
	if !permission {
		return nil, &analysisError{http.StatusForbidden, "the crawl agent fetches real pages — send permission=true to confirm you are authorized to crawl " + scrape.Target}
	}
	cfg.Normalize()
	client, err := llm.New(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if maxSteps <= 0 {
		maxSteps = agent.DefaultMaxSteps
	}
	if maxSteps > agent.HardMaxSteps {
		maxSteps = agent.HardMaxSteps
	}

	jobs, sem := s.crawlState()
	s.analysisMu.Lock()
	if job, busy := jobs[scrapeID]; busy && (job.State == "queued" || job.State == "running") {
		s.analysisMu.Unlock()
		return nil, &analysisError{http.StatusConflict, "a crawl run is already active for this scrape"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &crawlJob{
		ScrapeID: scrapeID, State: "queued", Model: client.Model(),
		MaxSteps: maxSteps, StartedAt: time.Now(), cancel: cancel,
	}
	jobs[scrapeID] = job
	s.analysisMu.Unlock()

	go func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			s.analysisMu.Lock()
			job.State = "cancelled"
			job.FinishedAt = time.Now()
			s.analysisMu.Unlock()
			return
		}
		defer func() { <-sem }()
		job.State = "running"
		a, err := agent.New(s.Store, client, cfg, scrape.Target)
		if err != nil {
			s.finishCrawlJob(job, nil, err.Error())
			return
		}
		res, rerr := a.RunCrawl(ctx, agent.CrawlOptions{ScrapeID: scrapeID, MaxSteps: maxSteps, Permission: true})
		s.finishCrawlJob(job, res, errString(rerr))
	}()

	return job, nil
}

// getScrapeAgent handles GET /api/scrapes/{id}/agent.
func (s *Server) getScrapeAgent(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	jobs, _ := s.crawlState()
	s.analysisMu.Lock()
	job := jobs[scrapeID]
	s.analysisMu.Unlock()

	log, err := s.Store.ListAgentCrawlLog(scrapeID, 500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary, _ := s.Store.ScrapeOption(scrapeID, "ai_agent_summary")
	writeJSON(w, http.StatusOK, map[string]any{"job": job, "log": log, "summary": summary})
}

// postScrapeAgentStop handles POST /api/scrapes/{id}/agent/stop.
func (s *Server) postScrapeAgentStop(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	jobs, _ := s.crawlState()
	s.analysisMu.Lock()
	job := jobs[scrapeID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if !busy {
		writeErr(w, http.StatusConflict, "no crawl run is active for this scrape")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scrape_id": scrapeID, "status": "stopping"})
}

// deleteScrapeAgent handles DELETE /api/scrapes/{id}/agent: clears the
// transcript + summary. Fetched pages stay — they are normal scrape results.
func (s *Server) deleteScrapeAgent(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	if _, err := s.Store.GetScrape(scrapeID); err != nil {
		if errors.Is(err, storage.ErrScrapeNotFound) {
			writeErr(w, http.StatusNotFound, "scrape not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jobs, _ := s.crawlState()
	s.analysisMu.Lock()
	job := jobs[scrapeID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if busy {
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			s.analysisMu.Lock()
			state := jobs[scrapeID].State
			s.analysisMu.Unlock()
			if state != "queued" && state != "running" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	deleted, err := s.Store.DeleteAgentCrawlLog(scrapeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.Store.MergeScrapeOptions(scrapeID, map[string]string{"ai_agent_summary": ""}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.analysisMu.Lock()
	delete(jobs, scrapeID)
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"scrape_id": scrapeID, "deleted": deleted})
}

// crawlState lazily initializes the crawl-run registry.
func (s *Server) crawlState() (map[string]*crawlJob, chan struct{}) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.crawlJobs == nil {
		s.crawlJobs = map[string]*crawlJob{}
	}
	if s.analysisSem == nil {
		s.analysisSem = make(chan struct{}, 1)
	}
	return s.crawlJobs, s.analysisSem
}

func (s *Server) finishCrawlJob(job *crawlJob, res *agent.CrawlResult, errMsg string) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job.FinishedAt = time.Now()
	job.Result = res
	if errMsg != "" {
		job.State = "error"
		job.Error = errMsg
		return
	}
	if res != nil && res.Stopped != "" {
		job.State = "cancelled"
		return
	}
	job.State = "done"
}
