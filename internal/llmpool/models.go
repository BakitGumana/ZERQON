package llmpool

// Model listing and single-profile probes: the registry's per-profile
// "Fetch models" and "Test" buttons, plus the health fallback for providers
// that do not serve a models endpoint (some relays only implement
// /chat/completions).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ListModels returns the model ids the profile's provider serves.
func ListModels(ctx context.Context, prof Profile) ([]string, error) {
	url := modelsURL(prof)
	if prof.Format == FormatAnthropic {
		// Anthropic defaults to 20 models per page; ask for the full list.
		url += "?limit=1000"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	applyAuth(req, prof)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", prof.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: read: %w", prof.Name, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(body)}
	}
	var out []string
	switch prof.Format {
	case FormatAnthropic, FormatOpenAI, FormatOpenAIResponse:
		var parsed struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("%s: decode models: %w", prof.Name, err)
		}
		for _, m := range parsed.Data {
			if m.ID != "" {
				out = append(out, m.ID)
			}
		}
	default: // ollama
		var parsed struct {
			Models []struct {
				Name string `json:"name"`
			} `json:"models"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("%s: decode models: %w", prof.Name, err)
		}
		for _, m := range parsed.Models {
			if m.Name != "" {
				out = append(out, m.Name)
			}
		}
	}
	return out, nil
}

// Probe verifies the profile end to end: the model listing when the provider
// serves one, otherwise a tiny completion.
func Probe(ctx context.Context, prof Profile) error {
	client := &http.Client{Timeout: 30 * time.Second}
	err := probeModels(ctx, client, prof)
	if err == nil {
		return nil
	}
	var he *httpError
	if errors.As(err, &he) && (he.Status == 404 || he.Status == 405 || he.Status == 501) {
		return pingChat(ctx, client, prof)
	}
	return err
}

func probeModels(ctx context.Context, client *http.Client, prof Profile) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, modelsURL(prof), nil)
	if err != nil {
		return err
	}
	applyAuth(req, prof)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", prof.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(raw)}
	}
	return nil
}

// pingChat verifies auth + reachability with a one-token completion.
func pingChat(ctx context.Context, client *http.Client, prof Profile) error {
	var payload any
	switch prof.Format {
	case FormatAnthropic:
		payload = map[string]any{
			"model": prof.Model, "max_tokens": 1,
			"messages": []map[string]any{{"role": "user", "content": "ping"}},
		}
	default:
		payload = map[string]any{
			"model": prof.Model, "max_tokens": 1, "stream": false,
			"messages": []map[string]any{{"role": "user", "content": "ping"}},
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL(prof), bytes.NewReader(body))
	if err != nil {
		return err
	}
	applyAuth(req, prof)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", prof.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(raw)}
	}
	return nil
}

// ProbeTools reports whether the provider accepts native tool-calling
// fields. It bypasses the pool's envelope fallback on purpose: a raw
// complete() call, so a tools rejection stays visible.
func ProbeTools(ctx context.Context, prof Profile) bool {
	client := &http.Client{Timeout: 60 * time.Second}
	dummy := []ToolSpec{{
		Name:        "answer",
		Description: "Reply tool for the probe.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
	}}
	req := &Request{
		System:    "Connectivity probe. Call the answer tool with {\"text\":\"ok\"}.",
		Prompt:    "probe",
		MaxTokens: 64,
		Tools:     dummy,
	}
	_, err := complete(ctx, client, prof, req)
	if err == nil {
		return true
	}
	return !isToolsRejection(err)
}

// ProbeResult is one profile's end-to-end probe outcome.
type ProbeResult struct {
	OK          bool     `json:"ok"`
	Error       string   `json:"error,omitempty"`
	Models      []string `json:"models,omitempty"`
	NativeTools bool     `json:"native_tools"`
}

// FullProbe runs models+completion reachability, lists models, and checks
// native tool support in one pass (the registry's Test button).
func FullProbe(ctx context.Context, prof Profile) ProbeResult {
	res := ProbeResult{}
	if err := Probe(ctx, prof); err != nil {
		res.Error = err.Error()
		// A wrong model id makes the completion probe fail while the key
		// itself is fine; the models listing (when the provider serves one)
		// names the exact ids the key can call.
		if models, lerr := ListModels(ctx, prof); lerr == nil && len(models) > 0 {
			if len(models) > 8 {
				models = models[:8]
			}
			res.Error += " - models this key can call: " + strings.Join(models, ", ")
		}
		return res
	}
	models, err := ListModels(ctx, prof)
	if err == nil {
		res.Models = models
	}
	// Model listing is optional (some relays only serve /chat/completions):
	// reachability already succeeded, so a failed listing is not fatal.
	res.NativeTools = ProbeTools(ctx, prof)
	res.OK = true
	return res
}

// trimList drops empty entries and truncates the list for transport.
func trimList(in []string, max int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}
