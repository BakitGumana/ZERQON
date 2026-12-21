package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeOllama is a minimal /api/tags + /api/chat + /api/embed server.
func fakeOllama(t *testing.T, chatReply string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]string{{"name": "qwen3.5:4b"}, {"name": "qwen3.5:9b"}},
			})
		case "/api/chat":
			var req ollamaChatRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode chat request: %v", err)
			}
			if req.Format != "json" {
				t.Errorf("format must be json, got %q", req.Format)
			}
			if req.Stream {
				t.Error("stream must be false")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message":           map[string]string{"role": "assistant", "content": chatReply},
				"done":              true,
				"prompt_eval_count": 42,
				"eval_count":        7,
			})
		case "/api/embed":
			var req struct {
				Model string   `json:"model"`
				Input []string `json:"input"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode embed request: %v", err)
			}
			if req.Model != "test-embed-model" {
				t.Errorf("embed model: got %q", req.Model)
			}
			vecs := make([][]float32, len(req.Input))
			for i := range req.Input {
				vecs[i] = []float32{0.25, -0.5, 1}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"embeddings": vecs})
		default:
			http.NotFound(w, r)
		}
	}))
}

func testConfig(base string) Config {
	c := DefaultConfig()
	c.BaseURL = base
	c.Model = "test-model"
	c.DeepModel = "test-deep-model"
	c.EmbedModel = "test-embed-model"
	return c
}

func TestOllamaHealthAndTags(t *testing.T) {
	srv := fakeOllama(t, `{"ok":true}`)
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("health: %v", err)
	}
	tags, err := c.Tags(context.Background())
	if err != nil {
		t.Fatalf("tags: %v", err)
	}
	if len(tags) != 2 || tags[0] != "qwen3.5:4b" {
		t.Fatalf("unexpected tags: %v", tags)
	}
}

func TestOllamaChatJSON(t *testing.T) {
	srv := fakeOllama(t, `{"assessment":"likely_real","priority":2}`)
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	var out struct {
		Assessment string `json:"assessment"`
		Priority   int    `json:"priority"`
	}
	usage, err := c.ChatJSON(context.Background(), "system", "user", &out)
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if out.Assessment != "likely_real" || out.Priority != 2 {
		t.Fatalf("unexpected decode: %+v", out)
	}
	if usage.PromptTokens != 42 || usage.CompletionTokens != 7 || usage.Total() != 49 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
}

func TestOllamaBadJSON(t *testing.T) {
	srv := fakeOllama(t, "Sure! Here is my analysis:")
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	var out map[string]any
	_, err = c.ChatJSON(context.Background(), "system", "user", &out)
	var bad *BadJSONError
	if !errors.As(err, &bad) {
		t.Fatalf("want BadJSONError, got %v", err)
	}
}

func TestOllamaHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "model not found", http.StatusNotFound)
	}))
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	err = c.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("want APIError 404, got %v", err)
	}
	if !strings.Contains(err.Error(), "model not found") {
		t.Fatalf("error should include body: %v", err)
	}
}

func TestOllamaEmbed(t *testing.T) {
	srv := fakeOllama(t, `{"ok":true}`)
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	vecs, err := c.Embed(context.Background(), []string{"page: home", "page: admin"})
	if err != nil {
		t.Fatalf("embed: %v", err)
	}
	if len(vecs) != 2 || len(vecs[0]) != 3 || vecs[1][2] != 1 {
		t.Fatalf("unexpected vectors: %v", vecs)
	}
	if empty, err := c.Embed(context.Background(), nil); err != nil || empty != nil {
		t.Fatalf("empty input: %v %v", empty, err)
	}
}

func TestNewRejectsRemoteWithoutOptIn(t *testing.T) {
	c := testConfig("http://10.0.0.5:11434")
	if _, err := New(c); err == nil {
		t.Fatal("remote endpoint must be rejected")
	}
}

func TestNewRejectsBlankSetup(t *testing.T) {
	if _, err := New(DefaultConfig()); err == nil {
		t.Fatal("blank config must not build a client")
	}
	c := DefaultConfig()
	c.BaseURL = "http://127.0.0.1:11434"
	if _, err := New(c); err == nil {
		t.Fatal("config without a model must not build a client")
	}
}

func TestOpenAIClientRoundTrip(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]string{{"id": "local-model"}},
			})
		case "/v1/chat/completions":
			var req openAIChatRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode: %v", err)
			}
			if req.ResponseFormat.Type != "json_object" {
				t.Errorf("response_format must be json_object")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{"content": `{"ok":true}`}}},
				"usage":   map[string]int{"prompt_tokens": 5, "completion_tokens": 2},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := DefaultConfig()
	c.Provider = ProviderOpenAI
	c.BaseURL = srv.URL
	c.Model = "test-model"
	client, err := New(c)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	tags, err := client.Tags(context.Background())
	if err != nil || len(tags) != 1 || tags[0] != "local-model" {
		t.Fatalf("tags: %v %v", tags, err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	usage, err := client.ChatJSON(context.Background(), "s", "u", &out)
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if !out.OK || usage.Total() != 7 {
		t.Fatalf("unexpected reply: %+v %+v", out, usage)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("unexpected last path %q", gotPath)
	}
}
