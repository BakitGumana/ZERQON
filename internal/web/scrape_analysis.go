package web

// Scraper annotation endpoints (phase 2). The annotation pass labels stored
// page digests / JS bundles / API paths; the optional semantic index embeds
// them for "find pages about X" search. Everything is advisory, cascade-
// deleted with the scrape, and off unless Local AI is enabled.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// annotateJob is the live status of one scrape annotation run.
type annotateJob struct {
	ScrapeID   string                `json:"scrape_id"`
	State      string                `json:"state"` // queued | running | done | error | cancelled
	Model      string                `json:"model,omitempty"`
	StartedAt  time.Time             `json:"started_at"`
	FinishedAt time.Time             `json:"finished_at,omitempty"`
	Result     *analyst.ScrapeResult `json:"result,omitempty"`
	Index      *analyst.IndexResult  `json:"index,omitempty"`
	Error      string                `json:"error,omitempty"`

	cancel context.CancelFunc
}

// postScrapeAnnotate handles POST /api/scrapes/{id}/annotate.
func (s *Server) postScrapeAnnotate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchScrapeAnnotation(r.PathValue("id"), body.Force)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Snapshot under the registry lock (the launched goroutine mutates the
	// job as soon as the semaphore frees).
	s.analysisMu.Lock()
	snapshot := *job
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusAccepted, &snapshot)
}

// launchScrapeAnnotation validates, registers, and starts one background
// annotation pass (annotations + optional semantic index). Shares the
// single-worker semaphore with scan analysis: one GPU, one AI job at a time.
func (s *Server) launchScrapeAnnotation(scrapeID string, force bool) (*annotateJob, error) {
	if _, err := s.Store.GetScrape(scrapeID); err != nil {
		if errors.Is(err, storage.ErrScrapeNotFound) {
			return nil, &analysisError{http.StatusNotFound, "scrape not found"}
		}
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if client == nil {
		return nil, &analysisError{http.StatusConflict, noAIConfigured}
	}
	if !chain && !cfg.Features.Scraper {
		return nil, &analysisError{http.StatusConflict, "scraper annotations are off - enable them under Settings → Local AI → What it may do"}
	}
	cfg.Normalize()

	jobs, sem := s.scrapeState()
	s.analysisMu.Lock()
	if job, busy := jobs[scrapeID]; busy && (job.State == "queued" || job.State == "running") {
		s.analysisMu.Unlock()
		return nil, &analysisError{http.StatusConflict, "an annotation pass is already running for this scrape"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &annotateJob{ScrapeID: scrapeID, State: "queued", Model: client.Model(), StartedAt: time.Now(), cancel: cancel}
	jobs[scrapeID] = job
	s.analysisMu.Unlock()

	go func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			// stopped before the run started: mark cancelled, keep rows
			s.analysisMu.Lock()
			job.State = "cancelled"
			job.FinishedAt = time.Now()
			s.analysisMu.Unlock()
			return
		}
		defer func() { <-sem }()
		s.analysisMu.Lock()
		job.State = "running"
		s.analysisMu.Unlock()
		a, err := analyst.New(s.Store, client, cfg)
		if err != nil {
			s.finishAnnotateJob(job, nil, nil, err.Error())
			return
		}
		res, rerr := a.AnnotateScrape(ctx, scrapeID, analyst.ScrapeOptions{Force: force})
		if ctx.Err() != nil {
			s.finishAnnotateJob(job, res, nil, "cancelled")
			return
		}
		if rerr != nil {
			s.finishAnnotateJob(job, res, nil, rerr.Error())
			return
		}
		var idx *analyst.IndexResult
		if cfg.Features.Embeddings {
			idx, rerr = a.IndexScrape(ctx, scrapeID)
		}
		s.finishAnnotateJob(job, res, idx, errString(rerr))
	}()

	return job, nil
}

// getScrapeAnnotations handles GET /api/scrapes/{id}/annotations.
func (s *Server) getScrapeAnnotations(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	jobs, _ := s.scrapeState()
	s.analysisMu.Lock()
	job := jobs[scrapeID]
	s.analysisMu.Unlock()

	anns, err := s.Store.ListScrapeAnnotations(scrapeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	embeds, err := s.Store.ListScrapeEmbeddings(scrapeID, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":         job,
		"annotations": anns,
		"indexed":     len(embeds),
	})
}

// postScrapeAnnotateStop handles POST /api/scrapes/{id}/annotations/stop:
// cancels a queued/running annotation pass WITHOUT deleting labels or vectors.
func (s *Server) postScrapeAnnotateStop(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	jobs, _ := s.scrapeState()
	s.analysisMu.Lock()
	job := jobs[scrapeID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if !busy {
		writeErr(w, http.StatusConflict, "no annotation pass is running for this scrape")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scrape_id": scrapeID, "status": "stopping"})
}

// deleteScrapeAnnotations handles DELETE /api/scrapes/{id}/annotations.
func (s *Server) deleteScrapeAnnotations(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	jobs, _ := s.scrapeState()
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
	annDeleted, err := s.Store.DeleteScrapeAnnotations(scrapeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	embDeleted, err := s.Store.DeleteScrapeEmbeddings(scrapeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.analysisMu.Lock()
	delete(jobs, scrapeID)
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"scrape_id":       scrapeID,
		"deleted":         annDeleted,
		"embeddings_gone": embDeleted,
	})
}

// getScrapeSearch handles GET /api/scrapes/{id}/search?q=...&k=10.
func (s *Server) getScrapeSearch(w http.ResponseWriter, r *http.Request) {
	scrapeID := r.PathValue("id")
	if _, err := s.Store.GetScrape(scrapeID); err != nil {
		if errors.Is(err, storage.ErrScrapeNotFound) {
			writeErr(w, http.StatusNotFound, "scrape not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg, err := llm.Resolve()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !cfg.Enabled || !cfg.Features.Embeddings {
		// The semantic index needs embeddings, which only the Local AI
		// config serves (the profile chain carries a chat model).
		writeErr(w, http.StatusConflict, "the semantic index is off - enable it under Settings → Local AI")
		return
	}
	k, _ := strconv.Atoi(r.URL.Query().Get("k"))
	a, err := analyst.NewFromConfig(s.Store, cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hits, err := a.SearchScrape(r.Context(), scrapeID, r.URL.Query().Get("q"), k)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": r.URL.Query().Get("q"), "hits": hits})
}

// scrapeState lazily initializes the scrape-annotation registry.
func (s *Server) scrapeState() (map[string]*annotateJob, chan struct{}) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.scrapeJobs == nil {
		s.scrapeJobs = map[string]*annotateJob{}
	}
	if s.analysisSem == nil {
		s.analysisSem = make(chan struct{}, 1)
	}
	return s.scrapeJobs, s.analysisSem
}

func (s *Server) finishAnnotateJob(job *annotateJob, res *analyst.ScrapeResult, idx *analyst.IndexResult, errMsg string) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job.FinishedAt = time.Now()
	job.Result = res
	job.Index = idx
	if errMsg != "" {
		job.State = "error"
		job.Error = errMsg
		return
	}
	if res != nil && res.Stopped == "cancelled" {
		job.State = "cancelled"
		return
	}
	job.State = "done"
}
