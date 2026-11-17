// Package web serves the local console API: REST for scans/findings and a
// WebSocket stream of live scan events. Designed to run on 127.0.0.1 only.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
	"github.com/IloveSinigang666/roastmywebsite/internal/engine"
	"github.com/IloveSinigang666/roastmywebsite/internal/httpclient"
	"github.com/IloveSinigang666/roastmywebsite/internal/notify"
	"github.com/IloveSinigang666/roastmywebsite/internal/oob"
	"github.com/IloveSinigang666/roastmywebsite/internal/report"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
	"github.com/IloveSinigang666/roastmywebsite/internal/templates"
)

// Server is the console API server.
type Server struct {
	Store    *storage.Store
	Static   string        // optional directory with the built React app
	Registry []core.Module // nil = full default registry (tests may inject a smaller one)

	mu      sync.Mutex
	live    map[string]*core.EventBus     // running scans by id
	cancels map[string]context.CancelFunc // cancel funcs for running scans
}

// New builds the API server over an open store.
func New(st *storage.Store, staticDir string) *Server {
	return &Server{Store: st, Static: staticDir, live: map[string]*core.EventBus{}, cancels: map[string]context.CancelFunc{}}
}

// Handler assembles the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/scans", s.listScans)
	mux.HandleFunc("POST /api/scans", s.startScan)
	mux.HandleFunc("GET /api/scans/{id}", s.getScan)
	mux.HandleFunc("GET /api/scans/{id}/findings", s.listFindings)
	mux.HandleFunc("GET /api/scans/{id}/assets", s.listAssets)
	mux.HandleFunc("GET /api/scans/{id}/profile", s.getProfile)
	mux.HandleFunc("GET /api/scans/{id}/reasoning", s.listReasoning)
	mux.HandleFunc("GET /api/scans/{id}/report", s.downloadReport)
	mux.HandleFunc("GET /api/scans/{id}/compare", s.compareScans)
	mux.HandleFunc("GET /api/scans/{id}/events", s.scanEvents) // WebSocket
	mux.HandleFunc("POST /api/scans/{id}/stop", s.stopScan)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/modules", s.listModules)
	mux.HandleFunc("GET /api/templates", s.listTemplates)
	mux.HandleFunc("POST /api/triage", s.triage)
	mux.HandleFunc("POST /api/auth/test", s.authTest)
	mux.HandleFunc("POST /api/replay", s.replay)
	mux.HandleFunc("/", s.serveStatic)
	return logRequests(mux)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// unknown API path: JSON 404 instead of the SPA fallback page
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if s.Static == "" {
		http.Error(w, "console UI not built (Phase 6)", http.StatusNotImplemented)
		return
	}
	index := filepath.Join(s.Static, "index.html")
	if r.URL.Path != "/" {
		p := filepath.Join(s.Static, filepath.Clean("/"+r.URL.Path))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			http.ServeFile(w, r, p)
			return
		}
	}
	http.ServeFile(w, r, index) // SPA fallback
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ---- handlers ----

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit := 50
	scans, err := s.Store.ListScans(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scans == nil {
		scans = []storage.ScanRow{}
	}
	writeJSON(w, http.StatusOK, scans)
}

// listTemplates returns loaded user templates plus any load errors.
func (s *Server) listTemplates(w http.ResponseWriter, r *http.Request) {
	loaded, errs := templates.Load(templates.DefaultDirs()...)
	out := struct {
		Templates []*templates.Template `json:"templates"`
		Errors    []string              `json:"errors"`
	}{Templates: loaded, Errors: []string{}}
	if out.Templates == nil {
		out.Templates = []*templates.Template{}
	}
	for _, e := range errs {
		out.Errors = append(out.Errors, e.Error())
	}
	writeJSON(w, http.StatusOK, out)
}

// getProfile returns the scan's target model (tech, auth, param
// semantics, noise profile) built by the brain between the scan waves.
func (s *Server) getProfile(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.GetProfile(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if t == nil {
		// scans that ran before the reasoning layer (or profiling skipped)
		writeJSON(w, http.StatusOK, map[string]any{"profile": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": t})
}

// listReasoning returns the persisted reasoning log (optionally filtered
// by ?module=) for the Reasoning screen.
func (s *Server) listReasoning(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.ListReasoning(r.PathValue("id"), r.URL.Query().Get("module"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []storage.ReasonRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// authTestBody is the POST /api/auth/test payload: credentials the user
// wants to verify from the Settings screen without starting a scan.
type authTestBody struct {
	Target       string `json:"target"`
	AuthCookie   string `json:"auth_cookie"`
	AuthLoginURL string `json:"auth_login_url"`
	AuthUsername string `json:"auth_username"`
	AuthPassword string `json:"auth_password"`
}

// authTest verifies credentials against a target and returns the learned
// auth model (logged_in + honest notes). Reuses the scanner's own login
// logic, so what the button reports is exactly what a scan will experience.
func (s *Server) authTest(w http.ResponseWriter, r *http.Request) {
	var body authTestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Target == "" {
		writeErr(w, http.StatusBadRequest, "need target")
		return
	}
	settings := core.DefaultSettings()
	settings.Target = body.Target
	settings.AuthEnabled = true
	settings.AuthCookie = body.AuthCookie
	settings.AuthLoginURL = body.AuthLoginURL
	settings.AuthUsername = body.AuthUsername
	settings.AuthPassword = body.AuthPassword
	if err := settings.Valid(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	client, err := httpclient.New(&settings)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, client.Authenticate(ctx))
}

// downloadReport serves a rendered scan report (md|html|json|sarif) as a
// downloadable file — the console's export buttons.
func (s *Server) downloadReport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}
	data, err := report.Build(s.Store, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var out []byte
	if strings.EqualFold(format, "pdf") {
		html, rerr := report.Render(data, "html")
		if rerr != nil {
			writeErr(w, http.StatusInternalServerError, rerr.Error())
			return
		}
		out, err = report.RenderPDF(html)
	} else {
		out, err = report.Render(data, format)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ext := map[string]string{"md": "md", "markdown": "md", "html": "html", "json": "json", "sarif": "sarif", "pdf": "pdf"}[strings.ToLower(format)]
	if ext == "" {
		ext = "txt"
	}
	name := fmt.Sprintf("rmw-report-%s.%s", data.Scan.ID[:8], ext)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// compareScans diffs one scan against another by fingerprint: which
// findings are new, resolved, or changed (severity/verdict/confidence).
// This is the continuous-monitoring view: re-scan weekly and read the delta.
func (s *Server) compareScans(w http.ResponseWriter, r *http.Request) {
	base := r.PathValue("id")
	against := r.URL.Query().Get("against")
	if against == "" {
		writeErr(w, http.StatusBadRequest, "need ?against=<other scan id>")
		return
	}
	if base == against {
		writeErr(w, http.StatusBadRequest, "cannot compare a scan with itself")
		return
	}
	baseFindings, err := s.Store.ListFindings(base)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	otherFindings, err := s.Store.ListFindings(against)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	byFP := func(fs []storage.Finding) map[string]storage.Finding {
		m := map[string]storage.Finding{}
		for _, f := range fs {
			m[f.Fingerprint] = f
		}
		return m
	}
	baseMap, otherMap := byFP(baseFindings), byFP(otherFindings)

	type delta struct {
		Title      string  `json:"title"`
		Severity   string  `json:"severity"`
		Verdict    string  `json:"verdict"`
		Confidence float64 `json:"confidence"`
		Asset      string  `json:"asset,omitempty"`
	}
	var newF, resolvedF, changedF []delta
	for fp, f := range baseMap {
		o, ok := otherMap[fp]
		if !ok {
			newF = append(newF, delta{f.Title, string(f.Severity), string(f.Verdict), f.Confidence, f.Asset})
			continue
		}
		if f.Severity != o.Severity || f.Verdict != o.Verdict || abs64(f.Confidence-o.Confidence) > 0.1 {
			changedF = append(changedF, delta{
				Title:    f.Title + fmt.Sprintf(" (%s→%s, %.0f%%→%.0f%%)", o.Severity, f.Severity, o.Confidence*100, f.Confidence*100),
				Severity: string(f.Severity), Verdict: string(f.Verdict), Confidence: f.Confidence, Asset: f.Asset,
			})
		}
	}
	for fp, o := range otherMap {
		if _, ok := baseMap[fp]; !ok {
			resolvedF = append(resolvedF, delta{o.Title, string(o.Severity), string(o.Verdict), o.Confidence, o.Asset})
		}
	}
	if newF == nil {
		newF = []delta{}
	}
	if resolvedF == nil {
		resolvedF = []delta{}
	}
	if changedF == nil {
		changedF = []delta{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"base": base, "against": against,
		"new": newF, "resolved": resolvedF, "changed": changedF,
		"summary": fmt.Sprintf("%d new · %d resolved · %d changed", len(newF), len(resolvedF), len(changedF)),
	})
}

func abs64(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// listModules returns metadata for every registered module.
func (s *Server) listModules(w http.ResponseWriter, r *http.Request) {
	registry := engine.DefaultRegistry()
	if s.Registry != nil {
		registry = s.Registry
	}
	writeJSON(w, http.StatusOK, engine.AllModuleInfo(registry))
}

// stats returns the dashboard overview for the latest scan (or ?scan_id=...).
func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	var (
		st  *storage.Stats
		err error
	)
	if id := r.URL.Query().Get("scan_id"); id != "" {
		st, err = s.Store.ScanStats(id)
	} else {
		st, err = s.Store.LatestStats()
	}
	if err != nil {
		if errors.Is(err, storage.ErrScanNotFound) {
			writeErr(w, http.StatusNotFound, "scan not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st == nil {
		// no scans yet: honest empty dashboard
		writeJSON(w, http.StatusOK, map[string]any{"scan_id": "", "assets": 0, "requests": 0,
			"findings": 0, "counts": map[string]int{}, "risk_score": 0})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	scan, err := s.Store.GetScan(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scan == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	counts, err := s.Store.CountFindings(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan": scan, "counts": counts})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	findings, err := s.Store.ListFindings(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if findings == nil {
		findings = []storage.Finding{}
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	assets, err := s.Store.ListAssets(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if assets == nil {
		assets = []storage.AssetRow{}
	}
	writeJSON(w, http.StatusOK, assets)
}

func (s *Server) triage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
		Status      string `json:"status"`
		Note        string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Fingerprint == "" || body.Status == "" {
		writeErr(w, http.StatusBadRequest, "need fingerprint and status")
		return
	}
	switch body.Status {
	case "confirmed", "false_positive", "ignored":
	default:
		writeErr(w, http.StatusBadRequest, "status must be confirmed, false_positive or ignored")
		return
	}
	if err := s.Store.Triage(body.Fingerprint, body.Status, body.Note); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// startScanBody is the POST /api/scans payload.
type startScanBody struct {
	Target     string  `json:"target"`
	Mode       string  `json:"mode"`
	Rate       float64 `json:"rate"`
	Permission bool    `json:"permission"`

	// Tuning + stealth (all optional; zero = engine defaults)
	Concurrency      int      `json:"concurrency"`
	Timeout          float64  `json:"timeout"`
	MaxRequests      int      `json:"max_requests"`
	MaxPages         int      `json:"max_pages"`
	Proxy            string   `json:"proxy"`
	ProxyPool        []string `json:"proxy_pool"`
	WAFEvasion       bool     `json:"waf_evasion"`
	AutoBackoff      bool     `json:"auto_backoff"`
	CaptchaAction    string   `json:"captcha_action"`
	RandomizeHeaders bool     `json:"randomize_headers"`
	RotateReferer    bool     `json:"rotate_referer"`
	HumanTiming      bool     `json:"human_timing"`
	PayloadEncoding  string   `json:"payload_encoding"`
	WAFAdapt         bool     `json:"waf_adapt"`
	ParamPollution   bool     `json:"param_pollution"`
	NormalizePaths   bool     `json:"normalize_paths"`
	RotateProtocol   bool     `json:"rotate_protocol"`
	Chunked          bool     `json:"chunked"`
	PadRequests      bool     `json:"pad_requests"`
	TLSRotate        bool     `json:"tls_rotate"`
	DoH              string   `json:"doh"`
	OOBDomain        string   `json:"oob_domain"`
	OOBListen        string   `json:"oob_listen"`

	// Authenticated testing (local-only; never echoed into reports)
	AuthEnabled  bool   `json:"auth_enabled"`
	AuthCookie   string `json:"auth_cookie"`
	AuthLoginURL string `json:"auth_login_url"`
	AuthUsername string `json:"auth_username"`
	AuthPassword string `json:"auth_password"`

	// Completion webhook
	NotifyWebhook string `json:"notify_webhook"`
	NotifyKind    string `json:"notify_kind"`
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var body startScanBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Target == "" {
		writeErr(w, http.StatusBadRequest, "need target")
		return
	}
	if body.Mode == "" {
		body.Mode = "safe"
	}

	settings := core.DefaultSettings()
	settings.Target = body.Target
	settings.Mode = core.Mode(body.Mode)
	if body.Rate > 0 {
		settings.Rate = body.Rate
	}
	if body.Concurrency > 0 {
		settings.Concurrency = body.Concurrency
	}
	if body.Timeout > 0 {
		settings.Timeout = body.Timeout
	}
	if body.MaxRequests > 0 {
		settings.MaxRequests = body.MaxRequests
	}
	if body.MaxPages > 0 {
		settings.MaxPages = body.MaxPages
	}
	settings.Runner = "web"
	settings.Proxy = body.Proxy
	settings.ProxyPool = body.ProxyPool
	settings.WAFEvasion = body.WAFEvasion
	settings.AutoBackoff = body.AutoBackoff
	if body.CaptchaAction != "" {
		settings.CaptchaAction = body.CaptchaAction
	}
	settings.RandomizeHeaders = body.RandomizeHeaders
	settings.RotateReferer = body.RotateReferer
	settings.HumanTiming = body.HumanTiming
	settings.PayloadEncoding = body.PayloadEncoding
	settings.WAFAdapt = body.WAFAdapt
	settings.ParamPollution = body.ParamPollution
	settings.NormalizePaths = body.NormalizePaths
	settings.RotateProtocol = body.RotateProtocol
	settings.Chunked = body.Chunked
	settings.PadRequests = body.PadRequests
	settings.TLSRotate = body.TLSRotate
	if body.DoH != "" {
		settings.DoH = body.DoH
	}
	if body.OOBDomain != "" {
		settings.OOBDomain = body.OOBDomain
	}
	if body.OOBListen != "" {
		settings.OOBListen = body.OOBListen
	}
	settings.AuthEnabled = body.AuthEnabled
	settings.AuthCookie = body.AuthCookie
	settings.AuthLoginURL = body.AuthLoginURL
	settings.AuthUsername = body.AuthUsername
	settings.AuthPassword = body.AuthPassword
	settings.NotifyWebhook = body.NotifyWebhook
	settings.NotifyKind = body.NotifyKind
	if err := settings.Valid(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if settings.Mode != core.ModePassive && settings.Mode != core.ModeSafe && !body.Permission {
		writeErr(w, http.StatusForbidden, "mode requires active testing; send permission=true to confirm you are authorized to test "+body.Target)
		return
	}

	httpClient, err := httpclient.New(&settings)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	scanID := uuid.NewString()
	bus := &core.EventBus{}
	s.mu.Lock()
	if len(s.live) > 0 {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "a scan is already running — stop it first")
		return
	}
	s.live[scanID] = bus
	s.mu.Unlock()

	// runner lands in the scan metadata so a restarted console can clean up
	// scans this process left behind
	pre := &core.ScanResult{ID: scanID, Target: settings.Target, Mode: string(settings.Mode), Status: "running",
		Settings: map[string]string{"runner": settings.Runner}}
	if err := s.Store.CreateScan(pre); err != nil {
		s.mu.Lock()
		delete(s.live, scanID)
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	go s.runScan(r.Context(), bus, httpClient, &settings, scanID)
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": scanID})
}

// runScan executes one scan and cleans up its live bus when done.
// The scan outlives the originating HTTP request, so it uses its own context.
func (s *Server) runScan(_ context.Context, bus *core.EventBus, client *httpclient.Client, settings *core.ScanSettings, scanID string) {
	defer func() {
		s.mu.Lock()
		delete(s.live, scanID)
		delete(s.cancels, scanID)
		s.mu.Unlock()
	}()

	registry := engine.DefaultRegistry()
	if s.Registry != nil {
		registry = s.Registry
	}
	// user templates from the default dirs join the registry
	if tmpls, _ := templates.Load(templates.DefaultDirs()...); len(tmpls) > 0 {
		for _, t := range tmpls {
			registry = append(registry, templates.TemplateModule{T: t})
		}
		bus.Publish(core.Event{Kind: core.EventProgress, Message: fmt.Sprintf("loaded %d user templates", len(tmpls))})
	}

	// out-of-band listener for the OOB modules (started per scan)
	var oobListener *oob.Listener
	if settings.OOBDomain != "" {
		addr := settings.OOBListen
		if addr == "" {
			addr = "127.0.0.1:8943"
		}
		oobListener = oob.New(addr)
		oobListener.Domain = settings.OOBDomain
		if err := oobListener.Start(); err != nil {
			bus.Publish(core.Event{Kind: core.EventProgress, Message: fmt.Sprintf("oob listener unavailable: %v", err)})
			oobListener = nil
		} else {
			defer oobListener.Close()
		}
	}

	// collect verified findings for the chaining engine (correlates after Run)
	var chainMu sync.Mutex
	var chainInput []core.Finding
	finder := &detection.Sink{
		Store:        s.Store,
		ScanID:       scanID,
		Bus:          bus,
		VerifyRounds: settings.VerifyRounds,
		Triage:       s.Store,
		OnFinding: func(f *core.Finding) {
			chainMu.Lock()
			chainInput = append(chainInput, *f)
			chainMu.Unlock()
		},
	}

	eng := &core.Engine{
		Registry:     registry,
		Bus:          bus,
		Client:       client,
		OOB:          oobListener,
		Brain:        brain.Profiler{},
		ProfileStore: s.Store,
		ReasonStore:  s.Store,
		Finder:       finder,
		Assets:       &storeAssetSink{store: s.Store, scanID: scanID},
	}
	eng.ScanID = scanID

	scanCtx, stop := context.WithCancel(context.Background())
	s.mu.Lock()
	s.cancels[scanID] = stop
	s.mu.Unlock()
	defer stop()

	// authenticated testing: establish the session before modules run so
	// every probe rides the authenticated view; failures never kill the scan
	if settings.AuthEnabled {
		authCtx, authCancel := context.WithTimeout(scanCtx, 45*time.Second)
		eng.Auth = client.Authenticate(authCtx)
		authCancel()
		bus.Publish(core.Event{Kind: core.EventReasoning, Module: "auth", ScanID: scanID,
			Message: "auth: " + eng.Auth.Notes, Data: map[string]any{"step": "auth", "logged_in": eng.Auth.LoggedIn}})
	}

	// keep History truthful while running: persist the request counter and
	// refresh the heartbeat every 10s, so a hard kill still shows progress
	go core.WatchRequests(scanCtx, bus, 10*time.Second, func(n int64) {
		_ = s.Store.UpdateScanRequests(scanID, n)
	})

	// dead-target fast-fail: 10 consecutive transport failures cancel the
	// scan so a dead port cannot burn the rest of the request budget.
	client.OnUnreachable = func() {
		bus.Publish(core.Event{Kind: core.EventScanError, ScanID: scanID,
			Message: "target unreachable — ending scan early (10 consecutive connection failures)"})
		stop()
	}

	bus.Publish(core.Event{Kind: core.EventScanStart, ScanID: scanID, Message: settings.Target})

	result, err := eng.Run(scanCtx, settings)
	if err != nil && scanCtx.Err() == nil {
		// genuine engine failure (bad settings, unreachable target bootstrap…)
		bus.Publish(core.Event{Kind: core.EventScanError, ScanID: scanID, Message: err.Error()})
		_ = s.Store.FinishScan(scanID, "failed")
		return
	}
	_ = s.Store.UpdateScanRequests(scanID, result.Requests)
	_ = s.Store.FinishScan(result.ID, result.Status)
	bus.Publish(core.Event{Kind: core.EventScanFinish, ScanID: scanID, Message: result.Status})

	// chaining engine: correlate the verified findings into breach
	// narratives (chains are findings too — they flow into counts/reports)
	chainMu.Lock()
	collected := chainInput
	chainMu.Unlock()
	profile, _ := s.Store.GetProfile(scanID)
	if cands := detection.ChainFindings(detection.ChainInput{
		Findings: collected,
		Profile:  profile,
		Requests: result.Requests,
	}); len(cands) > 0 {
		scope, serr := core.NewScope(settings.Target, false)
		if serr == nil {
			mcChain := core.NewModuleContext("chaining", settings, scope, bus, core.NewScanShared(), client, finder, nil)
			bus.Publish(core.Event{Kind: core.EventReasoning, Module: "chaining", ScanID: scanID,
				Message: fmt.Sprintf("chaining: correlated %d findings into %d breach narrative(s)", len(collected), len(cands)),
				Data:    map[string]any{"step": "conclusion"}})
			for i := range cands {
				_ = mcChain.AddFinding(context.Background(), &cands[i])
			}
		}
	}

	// webhook notification (best-effort; configured in Settings → Network)
	if settings.NotifyWebhook != "" {
		counts, _ := s.Store.CountFindings(scanID)
		sum := notify.Summary{Event: "scan_finish", Target: settings.Target, Status: result.Status, Counts: counts, Risk: storage.RiskScore(counts)}
		if nerr := notify.Fire(settings.NotifyWebhook, settings.NotifyKind, sum); nerr != nil {
			log.Printf("notification failed: %v", nerr)
		}
	}
}

// stopScan cancels a running scan. The runner persists the cancelled status.
// Scans not registered in this process (orphaned from a dead process, or
// started via the CLI) are force-marked cancelled so the console is never
// stuck on a scan it cannot stop.
func (s *Server) stopScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	cancel, ok := s.cancels[id]
	s.mu.Unlock()
	if !ok {
		// not running here: force-stop if the DB still says running
		scan, err := s.Store.GetScan(id)
		if err != nil || scan == nil {
			writeErr(w, http.StatusNotFound, "scan not found")
			return
		}
		if scan.Status != "running" {
			writeErr(w, http.StatusConflict, "scan is not running")
			return
		}
		_ = s.Store.FinishScan(id, "cancelled")
		writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": id, "status": "cancelled"})
		return
	}
	cancel()
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": id, "status": "stopping"})
}

// storeAssetSink persists assets for a scan.
type storeAssetSink struct {
	store  *storage.Store
	scanID string
}

func (a *storeAssetSink) AddAsset(ctx context.Context, mc *core.ModuleContext, asset core.Asset) error {
	return a.store.AddAsset(a.scanID, asset)
}

// scanEvents upgrades to WebSocket and streams live scan events.
func (s *Server) scanEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	bus := s.liveBus(id)
	if bus == nil {
		// scan not running: allow connection but say so, client can poll
		writeErr(w, http.StatusGone, "scan is not running")
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	// coder/websocket: Ping waits for a pong that only a read call can
	// process, so a write-only connection deadlocks on the first ping and
	// stops delivering scan events. Clients never send data; drain (and
	// discard) to keep control frames flowing.
	conn.SetReadLimit(512)
	go func() {
		// never let a panic in this helper kill the whole console
		defer func() {
			if r := recover(); r != nil {
				log.Printf("ws drain panicked: %v\n%s", r, debug.Stack())
			}
		}()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}()

	ch := bus.Subscribe(256)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if err := s.sendEvent(r.Context(), conn, ev); err != nil {
				return
			}
		case <-tick.C:
			// ping to keep the connection alive and detect disconnects
			if err := conn.Ping(r.Context()); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) liveBus(scanID string) *core.EventBus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live[scanID]
}

func (s *Server) sendEvent(ctx context.Context, conn *websocket.Conn, ev core.Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, b)
}

// ListenAndServe runs the API server on addr (host:port).
func (s *Server) ListenAndServe(addr string) error {
	// scans stuck in "running" cannot survive a restart (no live bus, no
	// cancel registration) - but only fail scans THIS server started;
	// CLI scans may still be running in another process.
	_ = s.Store.FailStaleWebRunningScans()
	fmt.Printf("console: http://%s\n", addr)
	return http.ListenAndServe(addr, s.Handler())
}
