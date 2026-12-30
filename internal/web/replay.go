package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/httpclient"
)

// The Repeater: interactive request replay from the console. Rails that
// remain: the method is whitelist-restricted, requests ride a rate-limited
// client, and a manual budget caps replays per hour so the feature cannot
// be abused as a proxy. The URL is unconstrained - the operator owns the
// target list and replay is a hand-driven, human-paced action.
type replayLimiter struct {
	mu     sync.Mutex
	window time.Time
	count  int
}

var replays = &replayLimiter{}

const replayBudgetPerHour = 60

// allow consumes one manual replay from the hourly budget.
func (l *replayLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.window) > time.Hour {
		l.window = now
		l.count = 0
	}
	if l.count >= replayBudgetPerHour {
		return false
	}
	l.count++
	return true
}

type replayBody struct {
	ScanID  string            `json:"scan_id"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

var replayMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodDelete: true, http.MethodPatch: true, http.MethodHead: true,
	http.MethodOptions: true,
}

type replayResponse struct {
	Status     int               `json:"status"`
	DurationMS int64             `json:"duration_ms"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
}

func (s *Server) replay(w http.ResponseWriter, r *http.Request) {
	var body replayBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ScanID == "" || body.URL == "" {
		writeErr(w, http.StatusBadRequest, "need scan_id and url")
		return
	}
	body.Method = strings.ToUpper(strings.TrimSpace(body.Method))
	if !replayMethods[body.Method] {
		writeErr(w, http.StatusBadRequest, "method not allowed")
		return
	}
	scan, err := s.Store.GetScan(body.ScanID)
	if err != nil || scan == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	if !replays.allow() {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("manual replay budget exhausted (%d/hour) - try again later", replayBudgetPerHour))
		return
	}

	settings := core.DefaultSettings()
	settings.Target = scan.Target
	settings.Rate = 5 // manual pacing: 5 req/s is plenty for hand-testing
	settings.Concurrency = 1
	settings.Timeout = 15
	client, cerr := httpclient.New(&settings)
	if cerr != nil {
		writeErr(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	// The replayed URL is the OPERATOR's explicit choice (cross-host replay
	// is allowed by design): register it as named intent with the dial
	// guard. The absolute rules still hold - even an operator cannot point
	// the console at the cloud metadata service.
	if g := client.EgressGuard(); g != nil {
		if ru, rerr := url.Parse(body.URL); rerr == nil {
			g.TargetHost(ru.Hostname())
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var reqBody []byte
	if body.Body != "" {
		reqBody = []byte(body.Body)
		if body.Headers["Content-Type"] == "" {
			body.Headers["Content-Type"] = "application/x-www-form-urlencoded"
		}
	}
	t0 := time.Now()
	resp, err := client.Do(ctx, body.Method, body.URL, reqBody, body.Headers)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "request failed: "+err.Error())
		return
	}
	hdrs := map[string]string{}
	for k, vs := range resp.Headers {
		if len(vs) > 0 {
			hdrs[k] = strings.Join(vs, ", ")
		}
	}
	out := replayResponse{
		Status:     resp.Status,
		DurationMS: time.Since(t0).Milliseconds(),
		Headers:    hdrs,
		Body:       clipString(resp.Body, 256*1024),
	}
	writeJSON(w, http.StatusOK, out)
}

func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n… (truncated)"
}
