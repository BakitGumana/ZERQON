package llmpool

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BakitGumana/zerqon/internal/llm"
)

// The chain's error says whether waiting can help: yes while any profile
// failed temporarily, no when all of them refused for good.
func TestChainErrorKnowsWhetherWaitingHelps(t *testing.T) {
	srv := func(status int) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	for name, tc := range map[string]struct {
		urls []string
		want bool
	}{
		"rate limited":              {[]string{srv(429)}, true},
		"bad key":                   {[]string{srv(401)}, false},
		"bad key, fallback is busy": {[]string{srv(401), srv(503)}, true},
		"offline":                   {[]string{down.URL}, true},
	} {
		var profiles []Profile
		for i, u := range tc.urls {
			profiles = append(profiles, Profile{Name: string(rune('a' + i)), Format: FormatOpenAI, BaseURL: u, Model: "m"})
		}
		_, err := New(profiles).Complete(context.Background(), &Request{Prompt: "x"})
		if !errors.Is(err, ErrAllFailed) || llm.IsTransient(err) != tc.want {
			t.Errorf("%s: err=%v transient=%v, want %v", name, err, llm.IsTransient(err), tc.want)
		}
	}
}
