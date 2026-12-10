// Package mcp is the Model Context Protocol client (roadmap phase 6):
// remote tool servers ride the same registry as local tools, so the SAME
// policy pipeline gates them (invariant 6) and the same trace records them.
// Two transports: stdio (a child process speaking newline-delimited
// JSON-RPC) and http (JSON-RPC POST per call).
//
// The client implements the minimum honest subset: initialize handshake,
// tools/list, tools/call. No resources, no prompts, no sampling — the
// exploiter needs tools, and a narrow client is an auditable client.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ProtocolVersion is the spec revision this client speaks.
const ProtocolVersion = "2024-11-05"

// ToolDef is one tool a server exposes.
type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// rpcRequest / rpcResponse are the JSON-RPC 2.0 envelope.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Client is one MCP server connection.
type Client interface {
	// ListTools returns the server's tool catalog.
	ListTools(ctx context.Context) ([]ToolDef, error)
	// CallTool invokes one tool; the text content of the reply is returned.
	CallTool(ctx context.Context, name string, args json.RawMessage) (string, error)
	// Close releases the transport.
	Close() error
	// ServerInfo names the connected server (for logs).
	ServerInfo() string
}

// ---- shared rpc helpers -------------------------------------------------------

func buildCall(method string, id int64, params any) ([]byte, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: raw})
}

func checkResp(raw []byte, id int64) (json.RawMessage, error) {
	var r rpcResponse
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("mcp: decode response: %w", err)
	}
	if r.Error != nil {
		return nil, fmt.Errorf("mcp: rpc error %d: %s", r.Error.Code, r.Error.Message)
	}
	if r.ID != id {
		return nil, fmt.Errorf("mcp: response id %d does not match request %d", r.ID, id)
	}
	return r.Result, nil
}

func callToolResult(result json.RawMessage) (string, error) {
	var tr struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(result, &tr); err != nil {
		return "", fmt.Errorf("mcp: decode tool result: %w", err)
	}
	var b strings.Builder
	for _, c := range tr.Content {
		if c.Type == "text" || c.Text != "" {
			b.WriteString(c.Text)
			b.WriteString("\n")
		}
	}
	if tr.IsError {
		return strings.TrimSpace(b.String()), fmt.Errorf("mcp: tool reported an error: %s", strings.TrimSpace(b.String()))
	}
	return strings.TrimSpace(b.String()), nil
}

// ---- stdio transport -----------------------------------------------------------

// StdioClient speaks MCP over a child process's stdin/stdout.
type StdioClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex // one request at a time on the pipe
	nextID int64
	info   string
}

// NewStdio launches the server process and performs the initialize
// handshake. The process is killed on Close.
func NewStdio(ctx context.Context, command string, args []string, env map[string]string) (*StdioClient, error) {
	cmd := exec.Command(command, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: stdout: %w", err)
	}
	cmd.Stderr = os.Stderr // server logs stay visible
	// Sealed env: only what the operator configured, plus the OS minimum.
	// Windows children hang at startup without SystemRoot — carry the
	// process-essential variables verbatim, nothing else from the panel.
	cmd.Env = minimalEnv()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp: start %s: %w", command, err)
	}
	c := &StdioClient{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), nextID: 1, info: command}
	if err := c.initialize(ctx); err != nil {
		_ = cmd.Process.Kill()
		return nil, err
	}
	return c, nil
}

func (c *StdioClient) ServerInfo() string { return c.info }

// minimalEnv returns the OS-essential variables a child process needs to
// even start (Windows is strict about SystemRoot), never the panel's full
// environment.
func minimalEnv() []string {
	keep := []string{"PATH", "HOME", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "TEMP", "TMP", "WINDIR"}
	var out []string
	for _, k := range keep {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// rpc sends one request and reads one reply (newline-delimited JSON).
func (c *StdioClient) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	id := c.nextID
	body, err := buildCall(method, id, params)
	if err != nil {
		return nil, err
	}
	if _, err := c.stdin.Write(append(body, '\n')); err != nil {
		return nil, fmt.Errorf("mcp: write: %w", err)
	}
	type outcome struct {
		raw []byte
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		line, err := c.stdout.ReadBytes('\n')
		done <- outcome{line, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case o := <-done:
		if o.err != nil {
			return nil, fmt.Errorf("mcp: read: %w", o.err)
		}
		return checkResp(o.raw, id)
	}
}

func (c *StdioClient) initialize(ctx context.Context) error {
	params := map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "zerqon", "version": "2.0"},
	}
	if _, err := c.rpc(ctx, "initialize", params); err != nil {
		return fmt.Errorf("mcp: initialize: %w", err)
	}
	// The initialized notification has no id and no reply.
	_, _ = c.stdin.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	return nil
}

func (c *StdioClient) ListTools(ctx context.Context) ([]ToolDef, error) {
	result, err := c.rpc(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var tl struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(result, &tl); err != nil {
		return nil, fmt.Errorf("mcp: decode tools: %w", err)
	}
	return tl.Tools, nil
}

func (c *StdioClient) CallTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	result, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	return callToolResult(result)
}

func (c *StdioClient) Close() error {
	_ = c.stdin.Close()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	return c.cmd.Wait()
}

// ---- http transport --------------------------------------------------------------

// HTTPClient speaks JSON-RPC over HTTP POST (streamable-http shape: one
// request, one response; an SSE body is parsed for its data line).
type HTTPClient struct {
	base  string
	hdrs  map[string]string
	hc    *http.Client
	mu    sync.Mutex
	next  int64
	info  string
}

// NewHTTP performs the initialize handshake over HTTP.
func NewHTTP(ctx context.Context, base string, hdrs map[string]string) (*HTTPClient, error) {
	c := &HTTPClient{
		base: strings.TrimSuffix(base, "/"),
		hdrs: hdrs,
		hc:   &http.Client{Timeout: 60 * time.Second},
		info: base,
	}
	if _, err := c.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "zerqon", "version": "2.0"},
	}); err != nil {
		return nil, fmt.Errorf("mcp: initialize: %w", err)
	}
	// initialized notification (HTTP: fire and ignore the response).
	_, _ = c.post(context.Background(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return c, nil
}

func (c *HTTPClient) ServerInfo() string { return c.info }

func (c *HTTPClient) post(ctx context.Context, body string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.hdrs {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcp: http: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp: http %d: %s", resp.StatusCode, truncateStr(string(raw), 200))
	}
	// SSE bodies carry the reply in data: lines.
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "data:") {
				return []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), nil
			}
		}
		return nil, fmt.Errorf("mcp: no data line in event stream")
	}
	return raw, nil
}

func (c *HTTPClient) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	id := c.next
	body, err := buildCall(method, id, params)
	if err != nil {
		return nil, err
	}
	raw, err := c.post(ctx, string(body))
	if err != nil {
		return nil, err
	}
	return checkResp(raw, id)
}

func (c *HTTPClient) ListTools(ctx context.Context) ([]ToolDef, error) {
	result, err := c.rpc(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var tl struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(result, &tl); err != nil {
		return nil, fmt.Errorf("mcp: decode tools: %w", err)
	}
	return tl.Tools, nil
}

func (c *HTTPClient) CallTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	result, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	return callToolResult(result)
}

func (c *HTTPClient) Close() error { return nil }

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
