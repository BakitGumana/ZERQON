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
	"net/http"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/sandbox"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func (s *Server) registerChat(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/chat/sessions", s.v2CreateChatSession)
	mux.HandleFunc("GET /api/v2/chat/sessions", s.v2ListChatSessions)
	mux.HandleFunc("PATCH /api/v2/chat/sessions/{id}", s.v2UpdateChatSession)
	mux.HandleFunc("DELETE /api/v2/chat/sessions/{id}", s.v2DeleteChatSession)
	mux.HandleFunc("GET /api/v2/chat/sessions/{id}/messages", s.v2ChatMessages)
	mux.HandleFunc("POST /api/v2/chat/sessions/{id}/messages", s.v2ChatSend)
	mux.HandleFunc("POST /api/v2/chat/sessions/{id}/cancel", s.v2ChatCancel)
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
	writeJSON(w, http.StatusOK, msgs)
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
}

func (s *Server) v2ChatSend(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Chat == nil {
		s.v2Unavailable(w)
		return
	}
	st := deps.Chat
	sessionID := r.PathValue("id")
	if _, err := st.GetSession(r.Context(), sessionID); err != nil {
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

	runCtx, cancel := context.WithCancel(r.Context())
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
			tool := &storage.ChatMessage{SessionID: sessionID, Role: storage.ChatRoleTool, Body: ev.Tool + ": " + ev.Summary + "\n" + ev.Body}
			_ = st.AppendMessage(context.WithoutCancel(r.Context()), tool)
		}
		data, _ := json.Marshal(ev)
		fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
	}

	answer, runErr := s.runChatTurn(runCtx, deps, sessionID, history, b.Body, emit)
	if runErr != nil && runCtx.Err() == nil {
		ev, _ := json.Marshal(agent.ChatEvent{Type: "error", Body: runErr.Error()})
		fmt.Fprintf(w, "data: %s\n\n", ev)
		flusher.Flush()
	}
	// persist the assistant turn unless the operator cancelled mid-run
	if answer != "" && runCtx.Err() == nil {
		_ = st.AppendMessage(context.WithoutCancel(r.Context()), &storage.ChatMessage{
			SessionID: sessionID, Role: storage.ChatRoleAssistant, Body: answer,
		})
	} else if runCtx.Err() != nil {
		_ = st.AppendMessage(context.WithoutCancel(r.Context()), &storage.ChatMessage{
			SessionID: sessionID, Role: storage.ChatRoleSystem, Body: "(cancelled)",
		})
	}
	fmt.Fprint(w, "data: {\"type\":\"done\"}\n\n")
	flusher.Flush()
	chatCancels.Delete(sessionID)
}

// runChatTurn assembles the run's moving parts: the provider pool from the
// LLM profile registry, and the single-gate pipeline (fresh rules so rule
// edits apply immediately; ConsoleApprovals is shared so an operator's
// decision wakes the blocked tool call exactly like it does for the engine).
func (s *Server) runChatTurn(ctx context.Context, deps *V2Deps, sessionID string, history []storage.ChatMessage, userMsg string, emit func(agent.ChatEvent)) (string, error) {
	if deps.LLM == nil {
		return "", fmt.Errorf("no LLM profile registry wired (PostgreSQL required)")
	}
	pool, err := poolFromProfiles(ctx, deps.LLM)
	if err != nil {
		return "", fmt.Errorf("no provider available: %w", err)
	}

	reg, err := tools.Standard()
	if err != nil {
		return "", fmt.Errorf("tool registry: %w", err)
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

	pipe, err := policy.New(policy.Options{
		// chat has no fixed target: the empty host gate allows every host,
		// the operator's scope rules and approvals stay in charge. TaskID
		// stays empty too: chat traffic is recorded with a NULL task (0007),
		// never attributed to a task that does not exist.
		Sandbox:   sandbox.PolicyRunnerFromEnv(),
		InProcess: &tools.InProcessRunner{Reg: reg, Env: &tools.Env{Traffic: deps.Traffic, Operator: deps.Approvals}},
		Rules:     policy.NewRules(rules, nil),
		Approvals: deps.Approvals,
	})
	if err != nil {
		return "", fmt.Errorf("policy pipeline: %w", err)
	}

	turns := make([]agent.ChatTurnRecord, 0, len(history))
	for _, m := range history {
		turns = append(turns, agent.ChatTurnRecord{Role: m.Role, Body: m.Body})
	}
	chatAgent := &agent.ChatAgent{Pool: pool, Exec: &agent.PipelineTools{Pipe: pipe}, Registry: reg}
	return chatAgent.Run(ctx, turns, userMsg, emit)
}
