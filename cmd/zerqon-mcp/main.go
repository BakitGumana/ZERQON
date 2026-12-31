// zerqon-mcp is the read-mostly MCP server over ZERQON's own data: scans,
// findings, triage and the retest action. stdio JSON-RPC 2.0 (protocol
// 2024-11-05), the minimum honest subset:
//
//	zerqon_health          - database posture
//	zerqon_list_scans      - recent scans (id, target, mode, status, counts)
//	zerqon_list_findings   - one scan's findings, most severe first
//	zerqon_get_finding     - one finding with its evidence
//	zerqon_retest          - re-run a finding's captured exchange (v2/pg)
//
// Deliberately NOT exposed: approvals (an MCP client must never answer an
// ask-rule - that decision belongs to the console's operator), rule CRUD,
// and anything that starts a scan.
//
// Limits: requests ≤ 1 MiB, responses ≤ 512 KiB.
package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/browserauth"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/loginagent"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/BakitGumana/zerqon/internal/web"
)

const (
	protocolVersion = "2024-11-05"
	maxRequest      = 1 << 20 // 1 MiB
	maxResponse     = 512_000 // 512 KiB
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func main() {
	limit := flag.Int("scans", 25, "default scan limit for zerqon_list_scans")
	flag.Parse()

	st, err := storage.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "zerqon-mcp: store: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	srv := &server{st: st, scanLimit: *limit}

	in := bufio.NewReaderSize(os.Stdin, maxRequest)
	enc := json.NewEncoder(os.Stdout)
	for {
		line, err := readLine(in)
		if err != nil {
			return // stdin closed or oversized: end the session
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		var req rpcRequest
		if json.Unmarshal([]byte(line), &req) != nil {
			writeErr(enc, nil, -32700, "parse error")
			continue
		}
		switch req.Method {
		case "initialize":
			writeOK(enc, req.ID, map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "zerqon", "version": "1"},
			})
		case "notifications/initialized":
			// notification: no response
		case "tools/list":
			writeOK(enc, req.ID, map[string]any{"tools": srv.tools()})
		case "tools/call":
			srv.call(enc, req)
		case "ping":
			writeOK(enc, req.ID, map[string]any{})
		default:
			writeErr(enc, req.ID, -32601, "unknown method "+req.Method)
		}
	}
}

func readLine(in *bufio.Reader) (string, error) {
	line, err := in.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > maxRequest {
		return "", fmt.Errorf("request too large")
	}
	return line, nil
}

func writeOK(enc *json.Encoder, id json.RawMessage, result any) {
	_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: clamp(result)})
}

func writeErr(enc *json.Encoder, id json.RawMessage, code int, msg string) {
	_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}

// clamp enforces the response ceiling; an oversized result becomes an error
// rather than a truncated lie.
func clamp(result any) any {
	b, err := json.Marshal(result)
	if err == nil && len(b) > maxResponse {
		return map[string]any{
			"content": []map[string]any{{"type": "text", "text": "response too large (>512KiB); narrow the request"}},
			"isError": true,
		}
	}
	return result
}

type server struct {
	st        *storage.Store
	scanLimit int
}

func (s *server) tools() []toolDef {
	obj := func(props string, required string) json.RawMessage {
		return json.RawMessage(`{"type":"object","properties":` + props + `,"required":` + required + `}`)
	}
	return []toolDef{
		{
			Name:        "zerqon_health",
			Description: "ZERQON database posture (postgres = full v2 capabilities, sqlite = v1 only)",
			InputSchema: obj("{}", "[]"),
		},
		{
			Name:        "zerqon_list_scans",
			Description: "recent scans: id, target, mode, status, finding counts",
			InputSchema: obj(`{"limit":{"type":"integer","description":"default 25"}}`, "[]"),
		},
		{
			Name:        "zerqon_list_findings",
			Description: "one scan's findings, most severe first",
			InputSchema: obj(`{"scan_id":{"type":"string"}}`, `["scan_id"]`),
		},
		{
			Name:        "zerqon_get_finding",
			Description: "one finding with its captured evidence",
			InputSchema: obj(`{"finding_id":{"type":"string"}}`, `["finding_id"]`),
		},
		{
			Name:        "zerqon_retest",
			Description: "re-run a finding's captured exchange and update its status (still_reproducible | fixed | cannot_confirm); postgres only",
			InputSchema: obj(`{"finding_id":{"type":"string"}}`, `["finding_id"]`),
		},
	}
}

func (s *server) call(enc *json.Encoder, req rpcRequest) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(req.Params, &p) != nil {
		writeErr(enc, req.ID, -32602, "invalid params")
		return
	}
	text := func(v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		writeOK(enc, req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(b)}},
		})
	}
	ctx := context.Background()
	switch p.Name {
	case "zerqon_health":
		text(map[string]any{"postgres": s.st.IsPostgres()})
	case "zerqon_list_scans":
		limit := s.scanLimit
		var a struct {
			Limit int `json:"limit"`
		}
		if json.Unmarshal(p.Arguments, &a) == nil && a.Limit > 0 {
			limit = a.Limit
		}
		rows, err := s.st.ListScans(limit)
		if err != nil {
			text(map[string]any{"error": err.Error()})
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			counts, _ := s.st.CountFindings(r.ID)
			out = append(out, map[string]any{
				"id": r.ID, "target": r.Target, "mode": r.Mode,
				"status": r.Status, "started_at": r.StartedAt,
				"findings": counts,
			})
		}
		text(out)
	case "zerqon_list_findings":
		var a struct {
			ScanID string `json:"scan_id"`
		}
		if json.Unmarshal(p.Arguments, &a) != nil || strings.TrimSpace(a.ScanID) == "" {
			writeErr(enc, req.ID, -32602, "scan_id required")
			return
		}
		rows, err := s.st.ListFindings(a.ScanID)
		if err != nil {
			text(map[string]any{"error": err.Error()})
			return
		}
		text(rows)
	case "zerqon_get_finding":
		var a struct {
			FindingID string `json:"finding_id"`
		}
		if json.Unmarshal(p.Arguments, &a) != nil || strings.TrimSpace(a.FindingID) == "" {
			writeErr(enc, req.ID, -32602, "finding_id required")
			return
		}
		f, err := s.st.GetFinding(strings.TrimSpace(a.FindingID))
		if err != nil {
			text(map[string]any{"error": err.Error()})
			return
		}
		text(f)
	case "zerqon_retest":
		var a struct {
			FindingID string `json:"finding_id"`
		}
		if json.Unmarshal(p.Arguments, &a) != nil || strings.TrimSpace(a.FindingID) == "" {
			writeErr(enc, req.ID, -32602, "finding_id required")
			return
		}
		if !s.st.IsPostgres() {
			text(map[string]any{"error": "retest needs PostgreSQL (the v2 evidence store)"})
			return
		}
		db := s.st.SQL()
		ts := traffic.NewPostgresStore(db, traffic.NewBlobStore(web.DefaultTrafficBlobDir()))
		v := evidence.NewVerifier(evidence.NewPostgresStore(db), ts, nil)
		// Auto re-login: an expired captured login is re-minted from the
		// operator's stored credentials before the retest concludes.
		outcome, reason, reloggedIn, err := v.RetestFindingAuto(ctx, strings.TrimSpace(a.FindingID), s.retestRelogin(db))
		if err != nil {
			text(map[string]any{"error": err.Error()})
			return
		}
		text(map[string]any{"outcome": string(outcome), "reason": reason, "relogged_in": reloggedIn})
	default:
		writeErr(enc, req.ID, -32602, "unknown tool "+p.Name)
	}
}

// retestRelogin builds the credentialed-login recovery for a retest: when the
// captured login has expired, a fresh session is minted from the operator's
// stored credentials. Best-effort - a missing secrets store or credential just
// leaves the retest inconclusive.
func (s *server) retestRelogin(db *sql.DB) evidence.ReloginFunc {
	key, err := auth.LoadOrCreateKey(auth.DefaultKeysDir())
	if err != nil {
		return nil
	}
	secrets, err := auth.NewSecretsStore(db, key)
	if err != nil {
		return nil
	}
	var analyzer browserauth.FormAnalyzer
	if cfg, cerr := llm.Resolve(); cerr == nil {
		if a, aerr := analyst.NewFromConfig(s.st, cfg); aerr == nil {
			analyzer = loginagent.FormAnalyzer(a)
		}
	}
	var sessions *auth.SessionStore
	base, berr := os.UserConfigDir()
	if berr != nil {
		base = "."
	}
	if ss, serr := auth.NewSessionStore(filepath.Join(base, "zerqon", "sessions"), auth.DefaultKeysDir()); serr == nil {
		sessions = ss
	}
	return loginagent.Deps{
		Credentials: auth.NewCredentialStore(secrets),
		Sessions:    sessions,
		Analyzer:    analyzer,
	}.Relogin()
}
