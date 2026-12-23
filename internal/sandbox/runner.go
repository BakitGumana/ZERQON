package sandbox

// The runner client + server contract (plan: zerqon-runner API). The server
// lives in cmd/zerqon-runner; the client lets a remote panel drive the same
// Backend interface over HTTP with a shared token.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RunnerClient is the HTTP Backend.
type RunnerClient struct {
	BaseURL string // e.g. http://127.0.0.1:8790
	Token   string
	HTTP    *http.Client
}

// NewRunnerClient wires a client with a sane timeout.
func NewRunnerClient(baseURL, token string) *RunnerClient {
	return &RunnerClient{BaseURL: strings.TrimSuffix(baseURL, "/"), Token: token,
		HTTP: &http.Client{Timeout: 35 * time.Minute}}
}

type runnerExecRequest struct {
	Spec *Spec `json:"spec"`
}

type runnerExecResponse struct {
	Result *Result `json:"result"`
	Error  string  `json:"error,omitempty"`
}

// Exec implements Backend over the runner API.
func (c *RunnerClient) Exec(ctx context.Context, spec *Spec) (*Result, error) {
	if err := Validate(spec); err != nil {
		return nil, err
	}
	body, err := json.Marshal(runnerExecRequest{Spec: spec})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/exec", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sandbox: runner: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var rr runnerExecResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		return nil, fmt.Errorf("sandbox: runner decode (HTTP %d): %w", resp.StatusCode, err)
	}
	if rr.Error != "" {
		return nil, fmt.Errorf("sandbox: runner: %s", rr.Error)
	}
	if rr.Result == nil {
		return nil, fmt.Errorf("sandbox: runner returned no result")
	}
	return rr.Result, nil
}

// Name implements Backend.
func (c *RunnerClient) Name() string { return "runner" }

// Ping implements Backend.
func (c *RunnerClient) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/health", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("runner health: HTTP %d", resp.StatusCode)
	}
	return nil
}

// ServeExec is the server side used by cmd/zerqon-runner: token-checked
// exec over a local Backend.
func ServeExec(backend Backend, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/health" {
			if err := backend.Ping(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(runnerExecResponse{Error: err.Error()})
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/exec" {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		var body runnerExecRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil || body.Spec == nil {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		res, err := backend.Exec(r.Context(), body.Spec)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(runnerExecResponse{Error: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(runnerExecResponse{Result: res})
	})
}
