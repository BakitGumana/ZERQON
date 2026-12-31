package web

// The shared-browser routes (governance C): live view, take-over, hand-back
// and the input relay. One browser instance per console, shared with the v2
// campaigns (the run endpoint hands the same instance to the runtime, so
// "take over" means the SAME tab the agent is working in).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/browserfetch"
)

var (
	browserMu       sync.Mutex
	sharedBrowser   *browserfetch.SharedBrowser
	sharedBrowserVM *browserViewMachine
)

// browserViewMachine holds the view state for the SSE stream: the latest
// frame (base64 PNG) and the lease snapshot.
type browserViewMachine struct {
	png     string // base64, latest frame
	updated time.Time
}

// shared returns the console's shared browser, creating it on first use.
// A console without Chrome/Edge reports 503 with the honest reason.
func (s *Server) sharedBrowser() (*browserfetch.SharedBrowser, error) {
	browserMu.Lock()
	defer browserMu.Unlock()
	if sharedBrowser != nil {
		return sharedBrowser, nil
	}
	profile := "data/browser-profiles/console"
	sb, err := browserfetch.NewShared(browserfetch.WithSharedProfile(profile))
	if err != nil {
		return nil, err
	}
	sharedBrowser = sb
	sharedBrowserVM = &browserViewMachine{}
	return sharedBrowser, nil
}

// exposeSharedBrowser hands the console's instance to a campaign runtime.
// It may be nil (no browser installed): the runtime then keeps per-call tabs.
func (s *Server) exposeSharedBrowser() *browserfetch.SharedBrowser {
	sb, err := s.sharedBrowser()
	if err != nil {
		return nil
	}
	return sb
}

func (s *Server) registerBrowser(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/browser/state", s.browserState)
	mux.HandleFunc("GET /api/browser/view", s.browserView)
	mux.HandleFunc("POST /api/browser/viewport", s.browserViewport)
	mux.HandleFunc("POST /api/browser/takeover", s.browserTakeOver)
	mux.HandleFunc("POST /api/browser/handback", s.browserHandBack)
	mux.HandleFunc("POST /api/browser/navigate", s.browserNavigate)
	mux.HandleFunc("POST /api/browser/click", s.browserClick)
	mux.HandleFunc("POST /api/browser/mouse", s.browserMouse)
	mux.HandleFunc("POST /api/browser/scroll", s.browserScroll)
	mux.HandleFunc("POST /api/browser/type", s.browserType)
	mux.HandleFunc("POST /api/browser/key", s.browserKey)
}

func (s *Server) browser() (*browserfetch.SharedBrowser, bool) {
	sb, err := s.sharedBrowser()
	if err != nil {
		return nil, false
	}
	return sb, true
}

func browserUnavailable(w http.ResponseWriter, err error) {
	writeErr(w, http.StatusServiceUnavailable, "shared browser unavailable: "+err.Error())
}

func (s *Server) browserState(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

// browserView streams the live frame + lease state over SSE. The frame is
// a viewport screenshot (PNG, base64) refreshed ~1.5s; clients scale
// it to their view and map clicks back onto viewport pixels.
func (s *Server) browserView(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	fl, okflush := w.(http.Flusher)
	if !okflush {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	// The lease is the console's view priority; the stream is read-only -
	// it must NOT extend an operator hold (actions extend, viewing doesn't).
	ctx := r.Context()
	tick := time.NewTicker(1500 * time.Millisecond)
	defer tick.Stop()
	// The stream reports every failure to the client each tick; zerqon.log
	// only needs each DISTINCT failure once (a boot failure's real reason -
	// e.g. what chrome printed before dying - would otherwise never leave
	// the UI chip and be lost on refresh).
	lastErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			shot, url, err := sb.Screenshot(ctx)
			payload := map[string]any{"state": sb.State(), "url": url}
			if err == nil {
				browserMu.Lock()
				if sharedBrowserVM == nil {
					sharedBrowserVM = &browserViewMachine{}
				}
				sharedBrowserVM.png = base64.StdEncoding.EncodeToString(shot)
				sharedBrowserVM.updated = time.Now()
				payload["png"] = sharedBrowserVM.png
				browserMu.Unlock()
				lastErr = ""
			} else {
				if err.Error() != lastErr {
					log.Printf("browser view: %v", err)
					lastErr = err.Error()
				}
				payload["error"] = err.Error()
			}
			b, _ := json.Marshal(payload)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
	}
}

type browserOpBody struct {
	URL    string  `json:"url,omitempty"`
	Reason string  `json:"reason,omitempty"`
	By     string  `json:"by,omitempty"`
	Action string  `json:"action,omitempty"`
	X      float64 `json:"x,omitempty"`
	Y      float64 `json:"y,omitempty"`
	DX     float64 `json:"dx,omitempty"`
	DY     float64 `json:"dy,omitempty"`
	Text   string  `json:"text,omitempty"`
	Key    string  `json:"key,omitempty"`
	Width  int64   `json:"width,omitempty"`
	Height int64   `json:"height,omitempty"`
}

func decodeBrowserBody(w http.ResponseWriter, r *http.Request) (browserOpBody, bool) {
	var b browserOpBody
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return b, false
		}
	}
	return b, true
}

// browserViewport fits the shared page to the console's live view.
func (s *Server) browserViewport(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	if b.Width <= 0 || b.Height <= 0 {
		writeErr(w, http.StatusBadRequest, "need width and height")
		return
	}
	if err := sb.SetViewport(b.Width, b.Height); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

func (s *Server) browserTakeOver(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, _ := decodeBrowserBody(w, r)
	writeJSON(w, http.StatusOK, sb.TakeOver(b.By, b.Reason))
}

func (s *Server) browserHandBack(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, _ := decodeBrowserBody(w, r)
	writeJSON(w, http.StatusOK, sb.HandBack(b.By))
}

func (s *Server) browserNavigate(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := sb.OperatorNavigate(ctx, b.URL); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

func (s *Server) browserClick(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sb.OperatorClick(ctx, b.X, b.Y); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

// browserMouse relays a raw mouse action (down/move/up) for click+drag.
func (s *Server) browserMouse(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	switch b.Action {
	case "down", "move", "up":
	default:
		writeErr(w, http.StatusBadRequest, "action must be down, move or up")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sb.OperatorMouse(ctx, b.Action, b.X, b.Y); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

func (s *Server) browserScroll(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sb.OperatorScroll(ctx, b.DX, b.DY); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

func (s *Server) browserType(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sb.OperatorType(ctx, b.Text); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}

func (s *Server) browserKey(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.browser()
	if !ok {
		browserUnavailable(w, errors.New("no Chrome/Edge installed"))
		return
	}
	b, ok := decodeBrowserBody(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sb.OperatorKey(ctx, b.Key); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sb.State())
}
