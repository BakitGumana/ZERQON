package tools

// The Ghidra sidecar tools (governance E): native binary analysis against a
// headless Ghidra REST service. Opt-in infrastructure — when
// ZERQON_GHIDRA_URL is unset (or the service is down) every tool refuses
// with "not configured", never a fabricated decompilation. Binaries are
// ANALYZED, never executed; the sidecar contract is documented in
// docker-compose.ghidra.yml.
//
// REST contract (all JSON, all under ZERQON_GHIDRA_URL):
//   GET  /status                     → {"ready":bool,"busy":bool}
//   POST /analyze  (multipart file)  → {"job_id":"..."}
//   GET  /job/{id}                   → {"state":"running|done|error","progress":N}
//   GET  /functions                  → [{"name":"...","address":"..."}]
//   GET  /decompile/{name or addr}   → {"code":"..."}
//   GET  /strings                    → [{"address":"...","value":"..."}]
//   GET  /attack_surface             → {"exports":[...],"entry":[...],"ranked":[...]}

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func ghidraBase() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("ZERQON_GHIDRA_URL")), "/")
}

// ghidraAvailable is the honest gate: no URL configured, no tools.
func ghidraAvailable() bool { return ghidraBase() != "" }

func ghidraNotConfigured(name string) *Result {
	return &Result{
		Summary: name + ": not configured",
		Output: []byte("The Ghidra sidecar is not running. Start it with " +
			"`docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d` " +
			"and set ZERQON_GHIDRA_URL (see the ghidra skill). Binary analysis needs the sidecar; nothing is faked."),
	}
}

// ghidraGet / ghidraPostJSON are the shared transport (bounded, fail-closed).
func ghidraGet(ctx context.Context, path string, out any) error {
	base := ghidraBase()
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("ghidra service unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ghidra %s: HTTP %d: %s", path, resp.StatusCode, truncate(string(body), 200))
	}
	return json.Unmarshal(body, out)
}

func ghidraUpload(ctx context.Context, path string, filename string, data []byte) (map[string]any, error) {
	base := ghidraBase()
	c, cancel := context.WithTimeout(ctx, 10*time.Minute) // analysis uploads can be large
	defer cancel()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, perr := mw.CreateFormFile("file", filename)
	if perr != nil {
		return nil, perr
	}
	if _, perr := part.Write(data); perr != nil {
		return nil, perr
	}
	if perr := mw.Close(); perr != nil {
		return nil, perr
	}
	req, err := http.NewRequestWithContext(c, http.MethodPost, base+path, &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ghidra service unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghidra %s: HTTP %d: %s", path, resp.StatusCode, truncate(string(body), 200))
	}
	out := map[string]any{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ---- the seven tools ----------------------------------------------------

type GhidraStatus struct{}

func (GhidraStatus) Name() string { return "ghidra_status" }
func (GhidraStatus) Risk() Risk   { return RiskRead }
func (GhidraStatus) Summary() string {
	return "is the Ghidra sidecar configured and ready (also reports how to start it)"
}
func (GhidraStatus) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

func (GhidraStatus) Run(ctx context.Context, env *Env, _ json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_status"), nil
	}
	var st struct {
		Ready bool   `json:"ready"`
		Busy  bool   `json:"busy"`
		Bin   string `json:"binary,omitempty"`
	}
	if err := ghidraGet(ctx, "/status", &st); err != nil {
		return &Result{Summary: "ghidra_status: unreachable", Output: []byte(err.Error())}, nil
	}
	state := "ready"
	if st.Busy {
		state = "busy"
	}
	if !st.Ready {
		state = "not ready"
	}
	return &Result{Summary: "ghidra: " + state, Output: []byte(state)}, nil
}

type GhidraAnalyze struct{}

func (GhidraAnalyze) Name() string { return "ghidra_analyze" }
func (GhidraAnalyze) Risk() Risk   { return RiskRead } // the binary is analyzed, never executed
func (GhidraAnalyze) Summary() string {
	return "submit a workspace binary for headless analysis (returns a job id; poll ghidra_job)"
}
func (GhidraAnalyze) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"binary path INSIDE the task dir"}},"required":["path"]}`)
}

func (GhidraAnalyze) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_analyze"), nil
	}
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Path) == "" {
		return nil, fmt.Errorf("ghidra_analyze: path required")
	}
	p := a.Path
	if !filepath.IsAbs(p) {
		p = filepath.Join(env.TaskDir, p)
	}
	clean := filepath.Clean(p)
	if env.TaskDir != "" && !strings.HasPrefix(clean, filepath.Clean(env.TaskDir)) {
		return nil, fmt.Errorf("ghidra_analyze: %q escapes the task dir", a.Path)
	}
	data, err := os.ReadFile(clean) //nolint:gosec // confined above
	if err != nil {
		return nil, err
	}
	if len(data) > 256<<20 {
		return nil, fmt.Errorf("ghidra_analyze: binary exceeds the 256 MiB cap")
	}
	out, err := ghidraUpload(ctx, "/analyze", filepath.Base(clean), data)
	if err != nil {
		return &Result{Summary: "ghidra_analyze: submit failed", Output: []byte(err.Error())}, nil
	}
	return &Result{Summary: fmt.Sprintf("analysis job %v submitted", out["job_id"]),
		Output: []byte(fmt.Sprintf("job_id: %v — poll ghidra_job", out["job_id"]))}, nil
}

type GhidraJob struct{}

func (GhidraJob) Name() string { return "ghidra_job" }
func (GhidraJob) Risk() Risk   { return RiskRead }
func (GhidraJob) Summary() string {
	return "poll a Ghidra analysis job (state running|done|error, progress percent)"
}
func (GhidraJob) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"job_id":{"type":"string"}},"required":["job_id"]}`)
}

func (GhidraJob) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_job"), nil
	}
	var a struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.JobID) == "" {
		return nil, fmt.Errorf("ghidra_job: job_id required")
	}
	var st struct {
		State    string `json:"state"`
		Progress int    `json:"progress"`
		Error    string `json:"error,omitempty"`
	}
	if err := ghidraGet(ctx, "/job/"+strings.TrimSpace(a.JobID), &st); err != nil {
		return &Result{Summary: "ghidra_job: unreachable", Output: []byte(err.Error())}, nil
	}
	msg := st.State
	if st.Progress > 0 {
		msg = fmt.Sprintf("%s (%d%%)", st.State, st.Progress)
	}
	if st.Error != "" {
		msg += " — " + st.Error
	}
	return &Result{Summary: "ghidra_job: " + msg, Output: []byte(msg)}, nil
}

type GhidraFunctions struct{}

func (GhidraFunctions) Name() string { return "ghidra_functions" }
func (GhidraFunctions) Risk() Risk   { return RiskRead }
func (GhidraFunctions) Summary() string {
	return "list the analyzed binary's functions (name + address), entry points and exports first"
}
func (GhidraFunctions) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer"}}}`)
}

func (GhidraFunctions) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_functions"), nil
	}
	var fns []map[string]any
	if err := ghidraGet(ctx, "/functions", &fns); err != nil {
		return &Result{Summary: "ghidra_functions: unreachable", Output: []byte(err.Error())}, nil
	}
	limit := 100
	var a struct {
		Limit int `json:"limit"`
	}
	if json.Unmarshal(raw, &a) == nil && a.Limit > 0 && a.Limit < 1000 {
		limit = a.Limit
	}
	var b strings.Builder
	for i, f := range fns {
		if i >= limit {
			fmt.Fprintf(&b, "… (%d more)\n", len(fns)-limit)
			break
		}
		fmt.Fprintf(&b, "%v  %v\n", f["address"], f["name"])
	}
	return &Result{Summary: fmt.Sprintf("%d functions", len(fns)), Output: []byte(b.String())}, nil
}

type GhidraDecompile struct{}

func (GhidraDecompile) Name() string { return "ghidra_decompile" }
func (GhidraDecompile) Risk() Risk   { return RiskRead }
func (GhidraDecompile) Summary() string {
	return "decompile one function by name or address (read selectively — survey first)"
}
func (GhidraDecompile) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","description":"function name or address"}},"required":["target"]}`)
}

func (GhidraDecompile) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_decompile"), nil
	}
	var a struct {
		Target string `json:"target"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Target) == "" {
		return nil, fmt.Errorf("ghidra_decompile: target required")
	}
	var out struct {
		Code string `json:"code"`
	}
	if err := ghidraGet(ctx, "/decompile/"+strings.ReplaceAll(strings.TrimSpace(a.Target), "/", "_"), &out); err != nil {
		return &Result{Summary: "ghidra_decompile: unreachable", Output: []byte(err.Error())}, nil
	}
	code := out.Code
	if len(code) > 512*1024 {
		code = code[:512*1024] + "\n…(truncated at 512 KiB)"
	}
	return &Result{Summary: fmt.Sprintf("decompiled %s (%d chars)", a.Target, len(out.Code)), Output: []byte(code)}, nil
}

type GhidraStrings struct{}

func (GhidraStrings) Name() string { return "ghidra_strings" }
func (GhidraStrings) Risk() Risk   { return RiskRead }
func (GhidraStrings) Summary() string {
	return "extract the binary's strings (URLs, SQL fragments, keys, error messages)"
}
func (GhidraStrings) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"filter":{"type":"string","description":"case-insensitive substring filter"}}}`)
}

func (GhidraStrings) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_strings"), nil
	}
	var a struct {
		Filter string `json:"filter"`
	}
	_ = json.Unmarshal(raw, &a)
	var strs []map[string]any
	if err := ghidraGet(ctx, "/strings", &strs); err != nil {
		return &Result{Summary: "ghidra_strings: unreachable", Output: []byte(err.Error())}, nil
	}
	var b strings.Builder
	count := 0
	for _, s := range strs {
		v, _ := s["value"].(string)
		if a.Filter != "" && !strings.Contains(strings.ToLower(v), strings.ToLower(a.Filter)) {
			continue
		}
		count++
		if count > 300 {
			b.WriteString("… (filter to see more)\n")
			break
		}
		fmt.Fprintf(&b, "%v  %s\n", s["address"], truncate(v, 160))
	}
	return &Result{Summary: fmt.Sprintf("%d strings", count), Output: []byte(b.String())}, nil
}

type GhidraAttackSurface struct{}

func (GhidraAttackSurface) Name() string { return "ghidra_attack_surface" }
func (GhidraAttackSurface) Risk() Risk   { return RiskRead }
func (GhidraAttackSurface) Summary() string {
	return "rank the binary's attack surface: exports, entry points, exposure-ordered functions"
}
func (GhidraAttackSurface) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

func (GhidraAttackSurface) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if !ghidraAvailable() {
		return ghidraNotConfigured("ghidra_attack_surface"), nil
	}
	var out struct {
		Exports []any `json:"exports"`
		Entry   []any `json:"entry"`
		Ranked  []any `json:"ranked"`
	}
	if err := ghidraGet(ctx, "/attack_surface", &out); err != nil {
		return &Result{Summary: "ghidra_attack_surface: unreachable", Output: []byte(err.Error())}, nil
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return &Result{Summary: fmt.Sprintf("%d exports, %d entry, %d ranked",
		len(out.Exports), len(out.Entry), len(out.Ranked)), Output: b}, nil
}
