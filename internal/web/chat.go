package web

// Chat stack routes (gap-closure G4.3): session CRUD, transcript reads and
// the streaming run endpoint. POSTing a user message starts the agent loop;
// the SSE stream relays tool calls, approval waits and the final answer.
// History is persisted per event, so a dropped connection never loses the
// transcript.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llmpool"

	"github.com/BakitGumana/zerqon/internal/agent"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/mcp"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/BakitGumana/zerqon/internal/skills"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

func (s *Server) registerChat(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/chat/sessions", s.v2CreateChatSession)
	mux.HandleFunc("GET /api/v2/chat/sessions", s.v2ListChatSessions)
	mux.HandleFunc("PATCH /api/v2/chat/sessions/{id}", s.v2UpdateChatSession)
	mux.HandleFunc("DELETE /api/v2/chat/sessions/{id}", s.v2DeleteChatSession)
	mux.HandleFunc("GET /api/v2/chat/sessions/{id}/messages", s.v2ChatMessages)
	mux.HandleFunc("POST /api/v2/chat/sessions/{id}/messages", s.v2ChatSend)
	mux.HandleFunc("POST /api/v2/chat/sessions/{id}/cancel", s.v2ChatCancel)
	mux.HandleFunc("GET /api/v2/chat/sessions/{id}/discovered", s.v2ChatDiscovered)
}

// v2ChatDiscovered returns the session's discovered entities, app id and
// origin - enough to pre-fill a dump request from the chat screen.
func (s *Server) v2ChatDiscovered(w http.ResponseWriter, r *http.Request) {
	out := s.chatDiscovered(r.PathValue("id"))
	if out == nil {
		writeErr(w, http.StatusNotFound, "session not found or nothing discovered")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) chat() storage.ChatStore {
	deps := s.v2()
	if deps == nil {
		return nil
	}
	return deps.Chat
}

// ---- sessions CRUD --------------------------------------------------------

func (s *Server) v2CreateChatSession(w http.ResponseWriter, r *http.Request) {
	st := s.chat()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b struct {
		Title       string `json:"title"`
		WorkspaceID string `json:"workspace_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b)
	sess := &storage.ChatSession{Title: b.Title, WorkspaceID: b.WorkspaceID}
	if err := st.CreateSession(r.Context(), sess); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, sess)
}

func (s *Server) v2ListChatSessions(w http.ResponseWriter, r *http.Request) {
	st := s.chat()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	sessions, err := st.ListSessions(r.Context(), r.URL.Query().Get("archived") == "1")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sessions == nil {
		sessions = []storage.ChatSession{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) v2UpdateChatSession(w http.ResponseWriter, r *http.Request) {
	st := s.chat()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var b struct {
		Title    *string `json:"title"`
		Archived *bool   `json:"archived"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	if b.Title != nil {
		if err := st.RenameSession(r.Context(), id, *b.Title); err != nil {
			s.chatErr(w, err)
			return
		}
	}
	if b.Archived != nil {
		if err := st.ArchiveSession(r.Context(), id, *b.Archived); err != nil {
			s.chatErr(w, err)
			return
		}
	}
	sess, err := st.GetSession(r.Context(), id)
	if err != nil {
		s.chatErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) v2DeleteChatSession(w http.ResponseWriter, r *http.Request) {
	st := s.chat()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.DeleteSession(r.Context(), r.PathValue("id")); err != nil {
		s.chatErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2ChatMessages(w http.ResponseWriter, r *http.Request) {
	st := s.chat()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	msgs, err := st.ListMessages(r.Context(), r.PathValue("id"), 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if msgs == nil {
		msgs = []storage.ChatMessage{}
	}
	// `running` tells the UI a turn is in flight for this session even when
	// its own stream dropped (navigation): the transcript keeps updating and
	// the answer lands when the turn finishes.
	_, running := chatCancels.Load(r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs, "running": running})
}

func (s *Server) chatErr(w http.ResponseWriter, err error) {
	if errors.Is(err, storage.ErrChatNotFound) {
		writeErr(w, http.StatusNotFound, "chat session not found")
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// ---- the run loop ---------------------------------------------------------

// chatCancels tracks the in-flight run per session so the operator can stop
// one. Keyed by session id; the entry lives only while the stream is open.
var chatCancels sync.Map // session id -> context.CancelFunc

func (s *Server) v2ChatCancel(w http.ResponseWriter, r *http.Request) {
	if v, ok := chatCancels.LoadAndDelete(r.PathValue("id")); ok {
		v.(context.CancelFunc)()
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type chatSendBody struct {
	Body string `json:"body"`
	// Session credentials (C8, memory-only - NEVER persisted): the
	// operator's authenticated view for this turn's request tools. Same
	// discipline as the exploiter's start body; the transcript never
	// records them and neither does the store.
	SessionCookie  string            `json:"session_cookie,omitempty"`
	SessionCookieB string            `json:"session_cookie_b,omitempty"`
	Bearer         string            `json:"bearer,omitempty"`
	SessionHeaders map[string]string `json:"session_headers,omitempty"`
}

func (s *Server) v2ChatSend(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Chat == nil {
		s.v2Unavailable(w)
		return
	}
	st := deps.Chat
	sessionID := r.PathValue("id")
	session, err := st.GetSession(r.Context(), sessionID)
	if err != nil {
		s.chatErr(w, err)
		return
	}
	var b chatSendBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil || b.Body == "" {
		writeErr(w, http.StatusBadRequest, "body is required")
		return
	}

	// persist the user turn first: history survives a dropped stream
	user := &storage.ChatMessage{SessionID: sessionID, Role: storage.ChatRoleUser, Body: b.Body}
	if err := st.AppendMessage(r.Context(), user); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	history, err := st.ListMessages(r.Context(), sessionID, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// the just-persisted user message is passed to the agent separately as
	// userMsg - drop it from the history so the prompt does not repeat it
	if n := len(history); n > 0 && history[n-1].ID == user.ID {
		history = history[:n-1]
	}

	// The turn runs on its OWN context, not the request's: navigating to
	// another section (or any drop of the SSE stream) must not kill an
	// in-flight agentic turn. Tool results persist as they land and the
	// answer persists at the end, so returning to this section reattaches
	// to the transcript (GET messages carries `running` while it works).
	// Only the explicit cancel endpoint stops it.
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if prev, ok := chatCancels.LoadOrStore(sessionID, cancel); ok {
		// one run per session: cancel the previous before starting a new one
		prev.(context.CancelFunc)()
		chatCancels.Store(sessionID, cancel)
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	emit := func(ev agent.ChatEvent) {
		// persist tool results so refresh keeps the full transcript
		if ev.Type == "tool_result" {
			body := ev.Detail
			if body == "" {
				body = ev.Body
			}
			tool := &storage.ChatMessage{SessionID: sessionID, Role: storage.ChatRoleTool, Body: ev.Tool + ": " + ev.Summary + "\n" + body}
			_ = st.AppendMessage(context.WithoutCancel(r.Context()), tool)
		}
		data, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
	}

	answer, runErr := s.runChatTurn(runCtx, deps, session, history, b.Body, emit, sessionFromBody(exploiterStartBody{
		SessionCookie:  b.SessionCookie,
		SessionCookieB: b.SessionCookieB,
		Bearer:         b.Bearer,
		SessionHeaders: b.SessionHeaders,
	}))
	persistCtx := context.WithoutCancel(runCtx)
	if runErr != nil && runCtx.Err() == nil {
		// persist the failure so the transcript shows WHY nothing answered -
		// a silent empty reply is the worst outcome for an operator
		_ = st.AppendMessage(persistCtx, &storage.ChatMessage{
			SessionID: sessionID, Role: storage.ChatRoleSystem, Body: "error: " + runErr.Error(),
		})
		ev, _ := json.Marshal(agent.ChatEvent{Type: "error", Body: runErr.Error()})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", ev)
		flusher.Flush()
	}
	// persist the assistant turn unless the operator cancelled mid-run
	if answer != "" && runCtx.Err() == nil {
		_ = st.AppendMessage(persistCtx, &storage.ChatMessage{
			SessionID: sessionID, Role: storage.ChatRoleAssistant, Body: answer,
		})
	} else if runCtx.Err() != nil {
		_ = st.AppendMessage(persistCtx, &storage.ChatMessage{
			SessionID: sessionID, Role: storage.ChatRoleSystem, Body: "(cancelled)",
		})
	}
	_, _ = fmt.Fprint(w, "data: {\"type\":\"done\"}\n\n")
	flusher.Flush()
	chatCancels.Delete(sessionID)
}

// runChatTurn assembles the run's moving parts: the provider pool from the
// LLM profile registry, the single-gate pipeline (fresh rules so rule edits
// apply immediately; ConsoleApprovals is shared so an operator's decision
// wakes the blocked tool call exactly like it does for the engine), and the
// workspace grounding that ties "the site" to real scans and findings.
func (s *Server) runChatTurn(ctx context.Context, deps *V2Deps, session *storage.ChatSession, history []storage.ChatMessage, userMsg string, emit func(agent.ChatEvent), creds *tools.SessionCreds) (string, error) {
	if deps.LLM == nil {
		// Chat works but the profile store does not: the secrets key could
		// not open the sealed rows (see the console log for the exact reason).
		return "", fmt.Errorf("no LLM profile registry available - the secrets key for this launch cannot open the sealed profiles (details in the console log); check the LLM screen")
	}
	pool, err := poolFromProfiles(ctx, deps.LLM)
	if err != nil {
		return "", fmt.Errorf("no provider available: %w", err)
	}

	reg, err := tools.ChatKit()
	if err != nil {
		return "", fmt.Errorf("tool registry: %w", err)
	}

	// Skills (exploiter-tier parity): load packs + register load_skill.
	// Embedding enrichment needs a single run model, which the pool does
	// not expose - the tool degrades to keyword retrieval, same as a run
	// without an embedding model.
	skStore, serr := skills.Load(skills.DirFromEnv())
	if serr != nil {
		return "", fmt.Errorf("skills: %w", serr)
	}
	if skStore.Count() > 0 {
		if err := reg.Register(&tools.SkillTool{Store: skStore}, true); err != nil {
			return "", fmt.Errorf("load_skill tool: %w", err)
		}
	}

	// MCP servers (exploiter-tier parity): remote tools ride the same
	// registry and the same pipeline; failures degrade to the log.
	if cfgs, lerr := mcp.LoadConfig(); lerr == nil && len(cfgs) > 0 {
		if _, _, aerr := mcp.Attach(ctx, reg, cfgs); aerr != nil {
			log.Printf("chat: mcp attach: %v", aerr)
		}
	}

	// the findings tool: the agent's read-only window into the operator's
	// scan history (needs the v1 store; nil in some tests = no tool),
	// merged with the v2 evidence store so a campaign's verified findings
	// are visible to chat just like the classic table's rows.
	if s.Store != nil {
		var ev evidence.Store
		if deps != nil {
			ev = deps.Evidence
		}
		if err := reg.Register(&findingsTool{st: s.Store, workspaceID: session.WorkspaceID, ev: ev}, true); err != nil {
			return "", fmt.Errorf("findings tool: %w", err)
		}
		// draft_finding (RiskWrite, so the asklist's write posture applies):
		// the chat model can PROPOSE a finding into the store - verdict
		// "suspected", module "chat" - never verified; only evidence-bound
		// scan output earns a verdict.
		if err := reg.Register(&draftFindingTool{st: s.Store, workspaceID: session.WorkspaceID}, true); err != nil {
			return "", fmt.Errorf("draft_finding tool: %w", err)
		}
		// report: the chat agent can run the SAME advisory narrative pass
		// the Export screen calls (evidence store merged) and store the
		// result on the scan, so every download carries it. Advisory only.
		if err := reg.Register(&reportTool{srv: s, workspaceID: session.WorkspaceID}, true); err != nil {
			return "", fmt.Errorf("report tool: %w", err)
		}
	}

	// interception rules: loaded fresh per turn so the Rules screen applies
	// to chat without a restart
	var rules []policy.Rule
	if deps.Intercept != nil {
		stored, rerr := deps.Intercept.ListRules(ctx)
		if rerr == nil {
			for _, sr := range stored {
				if !sr.Enabled {
					continue
				}
				rules = append(rules, policy.Rule{
					ID: sr.ID, Kind: policy.RuleKind(sr.Kind),
					Pattern: sr.Pattern, Action: policy.RuleAction(sr.Action),
				})
			}
		}
	}

	chatRunner := sandbox.PolicyRunnerFromEnv()
	// Chat has no fixed target, so no allowlist can be derived (A2): the
	// operator IS the boundary here, and the posture is explicit rather
	// than an accident of the env default.
	chatRunner.Net = sandbox.NetOpen
	// The request's TaskID stays empty (see below), so the sandbox needs its
	// own directory name; it matches chatEnv's TaskDir.
	chatRunner.ScratchID = "chat-" + session.ID
	// One boundary instance shared by the pipeline and the agent: shaped
	// tools re-frame their parsed output with the SAME nonce sequence the
	// pipeline frames use.
	framer := policy.NewBoundary()
	env, err := chatEnv(s, deps, session, creds)
	if err != nil {
		return "", err
	}
	pipe, err := policy.New(policy.Options{
		// chat has no fixed target: the empty host gate allows every host,
		// the operator's scope rules and approvals stay in charge. TaskID
		// stays empty too: chat traffic is recorded with a NULL task (0007),
		// never attributed to a task that does not exist.
		Sandbox:   chatRunner,
		InProcess: &tools.InProcessRunner{Reg: reg, Env: env},
		// The asklist makes state-changing tools (sqlmap, dalfox, heavy
		// tier) wait for the operator's approval card. The code-owned hard
		// denylist is retired (operator decision): nothing is refused
		// unconditionally. Operator rules stay first: an explicit operator
		// decision outranks the code defaults.
		Rules:     policy.NewRules(append(rules, policy.DefaultAsklist()...), nil),
		Approvals: deps.Approvals,
		Boundary:  framer,
		ToolRisk: func(name string) string {
			if e, ok := reg.Get(name); ok && e.Tool != nil {
				return string(e.Tool.Risk())
			}
			return ""
		},
	})
	if err != nil {
		return "", fmt.Errorf("policy pipeline: %w", err)
	}

	turns := make([]agent.ChatTurnRecord, 0, len(history))
	for _, m := range history {
		turns = append(turns, agent.ChatTurnRecord{Role: m.Role, Body: m.Body})
	}
	// Usage ledger: record which profile/model actually served every call
	// (failover makes the active profile a lie unless it is measured).
	var usageMu sync.Mutex
	var usageRows []*storage.LLMUsageRow
	pool.OnAttempt = func(attempt llmpool.Attempt) {
		if !attempt.OK {
			return // the ledger records which model actually served
		}
		usageMu.Lock()
		defer usageMu.Unlock()
		usageRows = append(usageRows, &storage.LLMUsageRow{
			ProfileID: attempt.Profile.ID, Role: "chat",
			Model:    attempt.Profile.Model,
			TokensIn: attempt.PromptTokens, TokensOut: attempt.CompletionTokens, CacheRead: attempt.CacheRead,
		})
	}
	chatAgent := &agent.ChatAgent{
		Pool: pool, Exec: &agent.PipelineTools{Pipe: pipe}, Registry: reg,
		Grounding: s.chatGrounding(session),
		Corpus:    s.chatCorpus(session.ID),
		Framer:    framer,
	}
	answer, err := chatAgent.Run(ctx, turns, userMsg, emit)
	usageMu.Lock()
	rows := usageRows
	usageMu.Unlock()
	if st := s.llmProfiles(); st != nil {
		recordCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, row := range rows {
			_ = st.RecordUsage(recordCtx, row) // ledger best-effort
		}
	}
	return answer, err
}

// chatEnv builds the chat tier's tool env: the same stores the engine
// reads, plus the console's shared browser (the model and the operator
// arbitrate it by lease, exactly like the exploiter tier) and the
// operator's replay rewrite rules. TaskDir points at a chat-scoped
// directory so browser screenshots have somewhere honest to land; there
// is no sandbox mount for it - in-process tools only.
//
// TaskID stays EMPTY (invariant 0007): the traffic index's task_id is a
// tasks-table UUID, and a chat session is not a task - chat traffic
// records with a NULL task. A synthetic "chat-<id>" id breaks the
// column's uuid cast and takes every http capture down with it; the
// traffic tools read the empty id as "all exchanges", which is the chat
// tier's documented posture (no fixed target, the operator is the
// boundary).
func chatEnv(s *Server, deps *V2Deps, session *storage.ChatSession, creds *tools.SessionCreds) (*tools.Env, error) {
	env := &tools.Env{
		TaskDir:  taskDirFor("chat-" + session.ID),
		Traffic:  deps.Traffic,
		Operator: deps.Approvals,
		Session:  creds, // memory-only (C8): this turn's authenticated view
	}
	if err := env.BindNetwork(tools.NetPolicy{NoTarget: true}); err != nil {
		return nil, err
	}
	if s != nil {
		env.SharedBrowser = s.exposeSharedBrowser()
	}
	if deps.Rewrites != nil {
		rw := deps.Rewrites
		env.Rewrites = func(ctx context.Context) ([]traffic.RewriteRule, error) {
			rules, err := rw.ListRewrites(ctx)
			if err != nil {
				return nil, err
			}
			// Only enabled rules reach the tool (same contract as the
			// campaign runtime wires).
			enabled := make([]traffic.RewriteRule, 0, len(rules))
			for _, r := range rules {
				if r.Enabled {
					enabled = append(enabled, r)
				}
			}
			return enabled, nil
		}
	}
	return env, nil
}

// chatCorpus returns the session's fact corpus, creating it on first use:
// ids, URL templates and endpoint candidates harvested in one answer are
// still there for the next one.
func (s *Server) chatCorpus(sessionID string) *agent.Corpus {
	s.chatCorporaMu.Lock()
	defer s.chatCorporaMu.Unlock()
	if s.chatCorpora == nil {
		s.chatCorpora = map[string]*agent.Corpus{}
	}
	if c, ok := s.chatCorpora[sessionID]; ok {
		return c
	}
	c := agent.NewCorpus()
	s.chatCorpora[sessionID] = c
	return c
}

// chatDiscovered returns what the session's corpus discovered: the entity
// vocabulary, the app id and the origin - enough to pre-fill a dump request.
func (s *Server) chatDiscovered(sessionID string) map[string]any {
	c := s.chatCorpus(sessionID)
	if c == nil {
		return nil
	}
	return c.Discovered()
}

// chatGrounding renders the workspace + recent scans + findings summary the
// agent sees on every completion. It is what lets "the login page" resolve
// to a real scan when the history holds many. Nil-store safe (tests).
func (s *Server) chatGrounding(session *storage.ChatSession) string {
	if s.Store == nil || session == nil {
		return ""
	}
	var b strings.Builder
	wsName := ""
	if session.WorkspaceID != "" {
		if ws, err := s.Store.GetWorkspace(session.WorkspaceID); err == nil {
			wsName = ws.Name
		}
	}

	// recent scans: the workspace's when bound, else the newest overall -
	// stated honestly either way
	scans, err := s.Store.ListWorkspaceScans(session.WorkspaceID, 5)
	if err != nil || len(scans) == 0 {
		scans, err = s.Store.ListScans(5)
	}
	if err != nil || len(scans) == 0 {
		return ""
	}
	scope := ""
	if wsName != "" {
		scope = fmt.Sprintf("workspace: %s", wsName)
	} else {
		scope = "no workspace bound - grounded in the most recent scan"
	}
	// findings of the newest scan, MERGED across the classic findings table
	// and the v2 evidence store (a v2 campaign records there; the merged
	// view is what the scan actually found). Computed first so its counts
	// can fill the newest scan's line even when the classic table has none.
	latest := scans[0]
	var latestFindings []storage.Finding
	var latestCounts map[string]int
	if data, derr := s.reportData(latest.ID); derr == nil && data != nil {
		latestFindings = data.Findings
		latestCounts = data.Counts
	} else if list, lerr := s.Store.ListFindings(latest.ID); lerr == nil {
		latestFindings = list
	}
	fmt.Fprintf(&b, "GROUNDING (%s)\nrecent scans:", scope)
	for _, sc := range scans {
		counts := sc.Counts
		if sc.ID == latest.ID && len(counts) == 0 {
			counts = latestCounts
		}
		fmt.Fprintf(&b, "\n- %s [%s] mode=%s id=%s", sc.Target, sc.Status, sc.Mode, sc.ID)
		if len(counts) > 0 {
			fmt.Fprintf(&b, " findings:")
			for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
				if n := counts[sev]; n > 0 {
					fmt.Fprintf(&b, " %s=%d", sev, n)
				}
			}
		}
	}

	// findings of the newest scan, capped: the baseline the model cites
	// without a tool round trip
	fmt.Fprintf(&b, "\nfindings in %s (newest scan):", latest.Target)
	n := 0
	for _, f := range latestFindings {
		if n >= 15 {
			fmt.Fprintf(&b, "\n… and %d more (call the findings tool to list)", len(latestFindings)-n)
			break
		}
		fmt.Fprintf(&b, "\n- [%s][%s] %s - %s", f.Severity, f.Verdict, f.Title, f.Asset)
		n++
	}
	if n == 0 {
		b.WriteString("\n(no findings recorded)")
	}
	return b.String()
}

// findingsTool is the chat agent's read-only window into scan history
// (G4.2 grounding, deep-lookup half): list or filter findings by scan and
// title/asset substring. Reads only - it can never write the graph.
type findingsTool struct {
	st          *storage.Store
	workspaceID string
	// ev merges the v2 campaigns' evidence findings for the requested scan
	// (same task id as the scan). Nil = classic findings table only.
	ev evidence.Store
}

func (f *findingsTool) Name() string     { return "findings" }
func (f *findingsTool) Risk() tools.Risk { return tools.RiskRead }

func (f *findingsTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "scan_id": {"type": "string", "description": "scan to read; omit for the newest scan in the session's workspace"},
    "q":       {"type": "string", "description": "substring filter over title and asset"},
    "limit":   {"type": "integer", "description": "max findings returned (default 20)"}
  }
}`)
}

func (f *findingsTool) Run(ctx context.Context, env *tools.Env, args json.RawMessage) (*tools.Result, error) {
	var a struct {
		ScanID string `json:"scan_id"`
		Q      string `json:"q"`
		Limit  int    `json:"limit"`
	}
	if len(args) > 0 {
		_ = json.Unmarshal(args, &a)
	}
	scanID := a.ScanID
	target := ""
	if scanID == "" {
		latest, err := f.st.LatestWorkspaceScan(f.workspaceID)
		if err != nil || latest == nil {
			scans, serr := f.st.ListScans(1)
			if serr != nil || len(scans) == 0 {
				return &tools.Result{Summary: "no scans recorded", Output: []byte("no scans recorded")}, nil
			}
			latest = &scans[0]
		}
		scanID = latest.ID
		target = latest.Target
	} else if row, err := f.st.GetScan(scanID); err == nil && row != nil {
		target = row.Target
	}
	findings, err := f.st.ListFindings(scanID)
	if err != nil {
		return nil, err
	}
	if f.ev != nil {
		if merged, merr := evidence.MergeIntoFindings(ctx, findings, f.ev, scanID, 500); merr == nil {
			findings = merged
		}
	}
	limit := a.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	type row struct {
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Verdict  string `json:"verdict"`
		Asset    string `json:"asset"`
	}
	q := strings.ToLower(a.Q)
	out := make([]row, 0, limit)
	for _, fnd := range findings {
		if q != "" && !strings.Contains(strings.ToLower(fnd.Title), q) && !strings.Contains(strings.ToLower(fnd.Asset), q) {
			continue
		}
		out = append(out, row{Title: fnd.Title, Severity: string(fnd.Severity), Verdict: string(fnd.Verdict), Asset: fnd.Asset})
		if len(out) >= limit {
			break
		}
	}
	body, _ := json.Marshal(map[string]any{"scan_id": scanID, "target": target, "count": len(out), "findings": out})
	return &tools.Result{Summary: fmt.Sprintf("%d findings for %s", len(out), firstOr(target, scanID)), Output: body}, nil
}

func firstOr(s, def string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return def
}

// draftFindingTool is the chat model's WRITE path into scan history: it
// PROPOSES a finding (verdict "suspected", module "chat") against a scan
// the operator can then verify or discard. RiskWrite - the asklist gates
// the call like every other state-changing tool, so a draft never lands
// silently. It can never set a verified verdict and never carries bound
// traffic proof: those belong to the evidence pipeline.
type draftFindingTool struct {
	st          *storage.Store
	workspaceID string
}

func (d *draftFindingTool) Name() string     { return "draft_finding" }
func (d *draftFindingTool) Risk() tools.Risk { return tools.RiskWrite }

func (d *draftFindingTool) Summary() string {
	return "draft a candidate finding into the store (verdict suspected, source chat): the operator reviews it - never a verified verdict"
}

func (d *draftFindingTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "scan_id":     {"type": "string", "description": "scan the draft belongs to; omit for the newest scan in the session's workspace"},
    "title":       {"type": "string"},
    "severity":    {"type": "string", "enum": ["info","low","medium","high","critical"]},
    "asset":       {"type": "string", "description": "the URL or host the draft is about"},
    "description": {"type": "string", "description": "what you observed and why it may be a finding"}
  },
  "required": ["title", "severity", "description"]
}`)
}

func (d *draftFindingTool) Run(ctx context.Context, env *tools.Env, args json.RawMessage) (*tools.Result, error) {
	var a struct {
		ScanID      string `json:"scan_id"`
		Title       string `json:"title"`
		Severity    string `json:"severity"`
		Asset       string `json:"asset"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("draft_finding: args: %w", err)
	}
	if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Description) == "" {
		return nil, fmt.Errorf("draft_finding: title and description are required")
	}
	severity := core.Severity(strings.ToLower(strings.TrimSpace(a.Severity)))
	switch severity {
	case core.SevInfo, core.SevLow, core.SevMedium, core.SevHigh, core.SevCritical:
	default:
		return nil, fmt.Errorf("draft_finding: severity must be one of info|low|medium|high|critical")
	}
	scanID := a.ScanID
	target := ""
	if scanID == "" {
		latest, err := d.st.LatestWorkspaceScan(d.workspaceID)
		if err != nil || latest == nil {
			scans, serr := d.st.ListScans(1)
			if serr != nil || len(scans) == 0 {
				return &tools.Result{Summary: "no scan to attach the draft to",
					Output: []byte("no scans recorded - a draft needs a scan to belong to; run a scan first")}, nil
			}
			latest = &scans[0]
		}
		scanID = latest.ID
		target = latest.Target
	} else if row, err := d.st.GetScan(scanID); err != nil || row == nil {
		return &tools.Result{Summary: "unknown scan " + scanID,
			Output: []byte("scan " + scanID + " does not exist - call the findings tool to list scans")}, nil
	} else {
		target = row.Target
	}
	// Dedup key: the same draft twice (a model retry, a second session)
	// collapses instead of spamming the operator's triage queue.
	fp := chatDraftFingerprint(a.Title, a.Asset)
	existing, err := d.st.ListFindings(scanID)
	if err == nil {
		for _, f := range existing {
			if f.Fingerprint == fp {
				return &tools.Result{Summary: "duplicate draft",
					Output: []byte("an identical draft already exists for this scan (id " + f.ID + ") - do not repeat it")}, nil
			}
		}
	}
	f := &core.Finding{
		ID:          uuid.NewString(),
		ScanID:      scanID,
		Title:       strings.TrimSpace(a.Title),
		Severity:    severity,
		Verdict:     core.VerdictSuspected,
		Confidence:  0.4, // an unverified AI proposal, stated numerically
		Asset:       strings.TrimSpace(a.Asset),
		Module:      "chat",
		Description: strings.TrimSpace(a.Description),
		Fingerprint: fp,
	}
	if err := d.st.AddFinding(f); err != nil {
		return nil, fmt.Errorf("draft_finding: %w", err)
	}
	body, _ := json.Marshal(map[string]any{"id": f.ID, "scan_id": scanID, "target": target, "verdict": string(f.Verdict)})
	return &tools.Result{Summary: fmt.Sprintf("drafted %q [%s] against %s (suspected - operator review required)", f.Title, severity, target), Output: body}, nil
}

// chatDraftFingerprint is the draft's dedup key (same scheme as the
// agent findings: fnv64 over a fixed domain prefix).
func chatDraftFingerprint(title, asset string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte("chat-draft|" + title + "|" + asset))
	return fmt.Sprintf("chat-%016x", h.Sum64())
}
