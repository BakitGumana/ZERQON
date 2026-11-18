package web

// Scan queue (Session 4): the console runs one scan at a time (one live
// bus, one budget), but hunters work in batches — a list of subdomains to
// roast overnight. Queued scans launch automatically, in order, when the
// current scan finishes. Queued items are removed, never started, while
// the operator is still choosing.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

type queuedScan struct {
	ID   string        `json:"id"`
	Body startScanBody `json:"body"`
}

type scanQueue struct {
	mu    sync.Mutex
	items []queuedScan
}

// queue is the console's single pending-scan queue (package-level: the
// server is a singleton per process).
var queue = &scanQueue{}

func (q *scanQueue) add(body startScanBody) queuedScan {
	q.mu.Lock()
	defer q.mu.Unlock()
	item := queuedScan{ID: uuid.NewString(), Body: body}
	q.items = append(q.items, item)
	return item
}

func (q *scanQueue) list() []queuedScan {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]queuedScan, len(q.items))
	copy(out, q.items)
	return out
}

func (q *scanQueue) remove(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, it := range q.items {
		if it.ID == id {
			q.items = append(q.items[:i], q.items[i+1:]...)
			return true
		}
	}
	return false
}

func (q *scanQueue) pop() (queuedScan, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return queuedScan{}, false
	}
	item := q.items[0]
	q.items = q.items[1:]
	return item, true
}

func (q *scanQueue) depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// queueScan adds a scan to the queue (POST /api/queue). If nothing is
// running the scan starts immediately; otherwise it waits its turn.
// Mission bodies are validated at ADD time too: a queued pentester item
// without its confirmation must fail loudly here, not silently at pop.
func (s *Server) queueScan(w http.ResponseWriter, r *http.Request) {
	var body startScanBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Target == "" {
		writeErr(w, http.StatusBadRequest, "need target")
		return
	}
	if status, msg, reject := missionReject(body); reject {
		writeErr(w, status, msg)
		return
	}
	// nothing running (so nothing will ever pump the queue): start at once
	if s.liveBusAny() == nil {
		s.launchScan(w, body)
		return
	}
	item := queue.add(body)
	writeJSON(w, http.StatusAccepted, map[string]string{
		"queued":      item.ID,
		"queue_depth": strconv.Itoa(queue.depth()),
	})
}

// listQueue returns the pending scans.
func (s *Server) listQueue(w http.ResponseWriter, r *http.Request) {
	items := queue.list()
	if items == nil {
		items = []queuedScan{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"queue": items, "depth": len(items)})
}

// removeQueueItem drops a queued scan before it starts.
func (s *Server) removeQueueItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !queue.remove(id) {
		writeErr(w, http.StatusNotFound, "queue item not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"removed": id})
}

// pumpQueue launches the next queued scan after one finishes. Called from
// runScan's cleanup; when a queued scan itself finishes, its cleanup pumps
// again — the queue drains one-by-one.
func (s *Server) pumpQueue() {
	if s.liveBusAny() != nil {
		return // a scan is running; its finish will pump again
	}
	item, ok := queue.pop()
	if !ok {
		return
	}
	s.launchScan(discardWriter{}, item.Body)
}

// liveBusAny returns any running scan's bus (queue gating).
func (s *Server) liveBusAny() *core.EventBus {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, bus := range s.live {
		return bus
	}
	return nil
}

// discardWriter absorbs the launchScan response for queued starts.
type discardWriter struct{}

func (discardWriter) Header() http.Header         { return http.Header{} }
func (discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (discardWriter) WriteHeader(int)             {}
