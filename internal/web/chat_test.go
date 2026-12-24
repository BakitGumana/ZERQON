package web

// G4.3 route tests over the memory chat store: session CRUD, the transcript
// read and the SSE send path with a scripted provider (answer-only - the
// tool gate behavior is covered by the agent and policy suites).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func newChatServer(t *testing.T) (*Server, storage.ChatStore, storage.LLMProfileStore) {
	t.Helper()
	srv := New(nil, "")
	chat := storage.NewChatMemoryStore()
	llm := storage.NewMemoryLLMProfiles()
	srv.V2 = &V2Deps{
		Chat: chat,
		LLM:  llm,
	}
	return srv, chat, llm
}

// scriptProvider wires a memory LLM profile at a scripted openai endpoint.
func scriptProvider(t *testing.T, st storage.LLMProfileStore, replies ...string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := ""
		if len(replies) > 0 {
			reply = replies[0]
			replies = replies[1:]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": reply}}},
			"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 7},
		})
	}))
	t.Cleanup(srv.Close)
	if err := st.Create(context.Background(), &storage.LLMProfile{
		Name: "scripted", Format: "openai", BaseURL: srv.URL, Model: "test", Priority: 1,
	}, "test-key"); err != nil {
		t.Fatal(err)
	}
}

func TestChatSessionCRUD(t *testing.T) {
	srv, _, _ := newChatServer(t)

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/chat/sessions",
		map[string]string{"title": "login page questions"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create: HTTP %d", res.StatusCode)
	}
	id := out["id"].(string)
	if out["title"] != "login page questions" {
		t.Fatalf("title: %v", out)
	}

	// sessions list is a bare JSON array
	list := func(path string) []map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s: HTTP %d", path, rec.Code)
		}
		var arr []map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&arr); err != nil {
			t.Fatalf("list %s: decode: %v", path, err)
		}
		return arr
	}
	if got := list("/api/v2/chat/sessions"); len(got) != 1 {
		t.Fatalf("listed %d sessions, want 1", len(got))
	}

	if res, _ = v2Request(t, srv, http.MethodPatch, "/api/v2/chat/sessions/"+id,
		map[string]any{"title": "renamed", "archived": true}); res.StatusCode != http.StatusOK {
		t.Fatalf("patch: HTTP %d", res.StatusCode)
	}

	// archived sessions drop out of the default list...
	if got := list("/api/v2/chat/sessions"); len(got) != 0 {
		t.Fatalf("archived session still listed: %v", got)
	}
	// ...and reappear with ?archived=1
	if got := list("/api/v2/chat/sessions?archived=1"); len(got) != 1 || got[0]["title"] != "renamed" {
		t.Fatalf("archived list: %v", got)
	}

	if res, _ := v2Request(t, srv, http.MethodDelete, "/api/v2/chat/sessions/"+id, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("delete: HTTP %d", res.StatusCode)
	}
	if res, _ := v2Request(t, srv, http.MethodPatch, "/api/v2/chat/sessions/missing-id", map[string]string{"title": "x"}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("patch missing: HTTP %d (want 404)", res.StatusCode)
	}
}

// chatSSE posts a message and collects the SSE data lines.
func chatSSE(t *testing.T, srv *Server, sessionID, body string) []string {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"body": body})
	req := httptest.NewRequest(http.MethodPost, "/api/v2/chat/sessions/"+sessionID+"/messages", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("send: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var lines []string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data: ") {
			lines = append(lines, strings.TrimPrefix(line, "data: "))
		}
	}
	return lines
}

func TestChatSendAnswerPathPersistsTranscript(t *testing.T) {
	srv, chat, llm := newChatServer(t)
	scriptProvider(t, llm, `{"answer":"The login page had 2 findings, both medium."}`)

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/chat/sessions", map[string]string{"title": "t"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create: HTTP %d", res.StatusCode)
	}
	id := out["id"].(string)

	lines := chatSSE(t, srv, id, "what did you find on the login page?")
	types := map[string]bool{}
	var answer string
	for _, l := range lines {
		var ev struct {
			Type string `json:"type"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal([]byte(l), &ev); err == nil {
			types[ev.Type] = true
			if ev.Type == "answer" {
				answer = ev.Body
			}
		}
	}
	if !types["answer"] || !types["done"] {
		t.Fatalf("SSE events missing answer/done: %v", lines)
	}
	if !strings.Contains(answer, "2 findings") {
		t.Fatalf("answer: %q", answer)
	}

	msgs, err := chat.ListMessages(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || msgs[0].Role != "user" || msgs[1].Role != "assistant" {
		t.Fatalf("transcript not persisted: %+v", msgs)
	}
	if !strings.Contains(msgs[1].Body, "2 findings") {
		t.Fatalf("assistant body: %q", msgs[1].Body)
	}
}

func TestChatSendWithoutProviderErrors(t *testing.T) {
	srv, _, _ := newChatServer(t)
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/chat/sessions", map[string]string{})
	id := out["id"].(string)
	lines := chatSSE(t, srv, id, "hello")
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "\"error\"") {
		t.Fatalf("expected an error event without a provider: %q", joined)
	}
	_ = res
}

func TestChatSendUnknownSession(t *testing.T) {
	srv, _, _ := newChatServer(t)
	payload, _ := json.Marshal(map[string]string{"body": "x"})
	req := httptest.NewRequest(http.MethodPost, "/api/v2/chat/sessions/nope/messages", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session: HTTP %d (want 404)", rec.Code)
	}
}

func TestChatRoutesUnavailableWithoutPostgres(t *testing.T) {
	srv := New(nil, "")
	res, _ := v2Request(t, srv, http.MethodGet, "/api/v2/chat/sessions", nil)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("chat without deps: HTTP %d (want 503)", res.StatusCode)
	}
}
