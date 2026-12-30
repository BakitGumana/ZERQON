package llmpool

// C8 tests: rotation integrity. The serving model is recorded (LastServed),
// and round-0 decomposition runs PINNED to the starred profile - no
// failover, an honest error when it fails. Decomposition determines every
// downstream intent; the worst place to silently downgrade is the decision
// everything else inherits.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func pinPool(t *testing.T, starServer, fallbackServer *httptest.Server) *Pool {
	t.Helper()
	profiles := []Profile{
		{ID: "star", Name: "GLM", Format: FormatOllama, BaseURL: starServer.URL, Model: "glm-5.3-flash", Active: true},
	}
	if fallbackServer != nil {
		profiles = append(profiles, Profile{ID: "fb", Name: "fallback", Format: FormatOllama, BaseURL: fallbackServer.URL, Model: "small-model"})
	}
	return New(profiles)
}

func TestPinnedDecomposerNeverFailsOver(t *testing.T) {
	var fallbackHits int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fallbackHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ollamaJSONReply(`{"goals":[{"title":"would come from the weak model"}]}`)))
	}))
	defer fallback.Close()

	p := pinPool(t, down, fallback)
	cm := NewChainModel(p)
	primary := cm.Primary()

	var out struct {
		Goals []struct{ Title string } `json:"goals"`
	}
	_, err := primary.ChatJSON(context.Background(), "system", "user", &out)
	if err == nil {
		t.Fatal("a pinned profile that is down must fail CLOSED, not fail over")
	}
	if !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("the pinned failure must name the pin, got: %v", err)
	}
	if fallbackHits != 0 {
		t.Fatalf("the pinned decomposer must never dial the fallback, got %d hits", fallbackHits)
	}
}

func TestPinnedDecomposerServesTheStar(t *testing.T) {
	star := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ollamaJSONReply(`{"goals":[{"title":"from the strong model"}]}`)))
	}))
	defer star.Close()
	p := pinPool(t, star, nil)
	cm := NewChainModel(p)
	primary := cm.Primary()
	if primary.Model() == "" {
		t.Fatal("the pinned client reports the starred model")
	}
	var out struct {
		Goals []struct{ Title string } `json:"goals"`
	}
	if _, err := primary.ChatJSON(context.Background(), "system", "user", &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Goals) != 1 || !strings.Contains(out.Goals[0].Title, "strong model") {
		t.Fatalf("pinned decomposition wrong: %+v", out)
	}
}

func TestLastServedRecordsTheAnsweringProfile(t *testing.T) {
	star := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ollamaJSONReply(`{"action":"noop"}`)))
	}))
	defer star.Close()
	p := pinPool(t, star, nil)
	cm := NewChainModel(p)
	var out map[string]any
	if _, err := cm.ChatJSON(context.Background(), "s", "u", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cm.LastServed(), "GLM") {
		t.Fatalf("LastServed must name the answering profile, got %q", cm.LastServed())
	}
}
