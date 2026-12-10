package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func filepathJoin(parts ...string) string {
	return filepath.Join(parts...)
}

// The test binary doubles as a fake stdio MCP server: re-exec with
// ZERQON_MCP_FAKE=1.
func TestMain(m *testing.M) {
	if os.Getenv("ZERQON_MCP_FAKE") == "1" {
		runFakeServer()
		return
	}
	os.Exit(m.Run())
}

func runFakeServer() {
	fmt.Fprintln(os.Stderr, "FAKE-SERVER started")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	w := bufio.NewWriter(os.Stdout)
	reply := func(id int64, result map[string]any) {
		// id goes on the ENVELOPE (JSON-RPC 2.0), and the line must end
		// with \n — the parent reads newline-delimited replies.
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`+"\n", id, mustJSON(result))
		w.Flush()
	}
	for sc.Scan() {
		fmt.Fprintln(os.Stderr, "FAKE-SERVER got:", sc.Text()[:min(80, len(sc.Text()))])
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		switch {
		case req.ID == 0:
			// A notification (no id) gets NO reply — replying would poison
			// the parent's next read.
			continue
		case req.Method == "initialize":
			reply(req.ID, map[string]any{"protocolVersion": ProtocolVersion,
				"serverInfo": map[string]string{"name": "fake-mcp", "version": "1"}})
		case req.Method == "tools/list":
			reply(req.ID, map[string]any{"tools": []map[string]any{{
				"name":        "echo",
				"description": "echo the text back",
				"inputSchema": json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
			}}})
		case req.Method == "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			var a struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(p.Arguments, &a)
			reply(req.ID, map[string]any{"content": []map[string]string{
				{"type": "text", "text": "echoed: " + a.Text},
			}})
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32601,"message":"no such method"}}`+"\n", req.ID)
			w.Flush()
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestStdioHandshakeListAndCall(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := NewStdio(ctx, exe, nil, map[string]string{"ZERQON_MCP_FAKE": "1"})
	if err != nil {
		t.Fatalf("new stdio: %v", err)
	}
	defer c.Close()

	defs, err := c.ListTools(ctx)
	if err != nil || len(defs) != 1 || defs[0].Name != "echo" {
		t.Fatalf("list: %v %+v", err, defs)
	}
	out, err := c.CallTool(ctx, "echo", json.RawMessage(`{"text":"hello mcp"}`))
	if err != nil || out != "echoed: hello mcp" {
		t.Fatalf("call: %v %q", err, out)
	}
}

func TestHTTPHandshakeListAndCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}`)
		case "tools/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ping","description":"returns pong"}]}}`)
		case "tools/call":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"pong"}]}}`)
		default:
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":9,"error":{"code":-32601,"message":"bad"}}`)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	c, err := NewHTTP(ctx, srv.URL, map[string]string{"Authorization": "Bearer t"})
	if err != nil {
		t.Fatalf("new http: %v", err)
	}
	defer c.Close()

	defs, err := c.ListTools(ctx)
	if err != nil || len(defs) != 1 || defs[0].Name != "ping" {
		t.Fatalf("list: %v %+v", err, defs)
	}
	out, err := c.CallTool(ctx, "ping", nil)
	if err != nil || out != "pong" {
		t.Fatalf("call: %v %q", err, out)
	}
}

func TestAttachFiltersNamespacesAndGrades(t *testing.T) {
	// stdio fake server via config.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfgs := []ServerConfig{
		{Name: "fake", Transport: "stdio", Command: exe, Env: map[string]string{"ZERQON_MCP_FAKE": "1"},
			AllowedTools: []string{"echo"}}, // echo is the only tool it has; allowed
		{Name: "ghost", Transport: "stdio", Command: "definitely-not-a-real-binary-xyz"},
	}
	reg := tools.New()
	attached, notes, err := Attach(context.Background(), reg, cfgs)
	if err != nil {
		t.Fatal(err)
	}
	if attached != 1 {
		t.Fatalf("attached %d (%v)", attached, notes)
	}
	entry, ok := reg.Get("fake_echo")
	if !ok {
		t.Fatalf("namespaced tool missing; have %v", reg.Names())
	}
	if entry.Tool.Risk() != tools.RiskNetwork {
		t.Fatalf("default risk must be network: %v", entry.Tool.Risk())
	}
	// The broken server was skipped with a note, not fatal.
	if !strings.Contains(strings.Join(notes, ";"), "skip ghost") {
		t.Fatalf("notes: %v", notes)
	}
	// Run through the adapter: in-process lane passes args verbatim.
	res, err := entry.Tool.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"text":"hi"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(string(res.Output), "echoed: hi") {
		t.Fatalf("output: %s", res.Output)
	}
}

func TestLoadConfigMissingIsNil(t *testing.T) {
	t.Setenv("ZERQON_MCP_CONFIG", filepathJoin(t.TempDir(), "nope.json"))
	cfg, err := LoadConfig()
	if err != nil || cfg != nil {
		t.Fatalf("missing config: %v %v", cfg, err)
	}
}
