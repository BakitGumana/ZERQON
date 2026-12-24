package orchestrator

// run_module tests: the tool relays, the runner disciplines. Unknown
// modules and mode-escalation attempts refuse without consuming the cap; a
// real module run lands its findings in the relational store the planner's
// brief reads.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func TestRunModuleToolRelays(t *testing.T) {
	calls := 0
	tool := &tools.RunModuleTool{Runner: runnerFunc(func(ctx context.Context, module string) (string, error) {
		calls++
		return module + " ran", nil
	})}

	res, err := tool.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"module":"headers"}`))
	if err != nil || !strings.Contains(res.Summary, "headers ran") {
		t.Fatalf("relay: %v %+v", err, res)
	}

	if _, err := tool.Run(context.Background(), &tools.Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("empty module name accepted")
	}
	if calls != 1 {
		t.Fatalf("an empty name consumed a real run: %d", calls)
	}

	// Unwired tier: honest refusal, not a panic.
	bare := &tools.RunModuleTool{}
	if _, err := bare.Run(context.Background(), &tools.Env{}, json.RawMessage(`{"module":"headers"}`)); err == nil {
		t.Fatal("unwired runner accepted")
	}
}

type runnerFunc func(ctx context.Context, module string) (string, error)

func (f runnerFunc) RunModule(ctx context.Context, module string) (string, error) {
	return f(ctx, module)
}

func TestModuleRunnerCapAndCeiling(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "trigger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	r := &campaignModuleRunner{
		store: st, taskID: "t-trigger", target: "https://x.example", mode: "safe",
	}

	// Unknown module: refused, and the cap is not consumed.
	if _, err := r.RunModule(context.Background(), "made_up_module"); err == nil {
		t.Fatal("unknown module accepted")
	}
	if r.runs != 0 {
		t.Fatalf("unknown module consumed the cap: %d", r.runs)
	}

	// Mode ceiling: injection needs active; the campaign runs at safe.
	if _, err := r.RunModule(context.Background(), "injection"); err == nil {
		t.Fatal("active module accepted at safe ceiling")
	}
	if r.runs != 0 {
		t.Fatalf("ceiling refusal consumed the cap: %d", r.runs)
	}

	// Cap: exhaust the remaining budget with a cheap always-allowed module.
	r.mu.Lock()
	r.runs = moduleTriggerCap
	r.mu.Unlock()
	if _, err := r.RunModule(context.Background(), "headers"); err == nil {
		t.Fatal("cap not enforced")
	}
}

func TestModuleRunnerRunsModuleAndRecordsFindings(t *testing.T) {
	// A bare 200 with no security headers: the headers module flags them.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "trigger-live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.CreateScan(&core.ScanResult{ID: "t-live", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	r := &campaignModuleRunner{
		store: st, taskID: "t-live", target: target.URL, mode: "safe",
	}
	summary, err := r.RunModule(context.Background(), "headers")
	if err != nil {
		t.Fatalf("headers module run: %v", err)
	}
	if !strings.Contains(summary, "headers") {
		t.Fatalf("summary lost the module name: %q", summary)
	}
	if r.runs != 1 {
		t.Fatalf("run count: %d", r.runs)
	}
	// The planner's brief reads the relational store: the module's findings
	// must be there.
	finds, ferr := st.ListFindings("t-live")
	if ferr != nil {
		t.Fatal(ferr)
	}
	if len(finds) == 0 {
		t.Fatal("headers module recorded no findings on a bare 200")
	}
}

func TestRunModuleRegisteredInOffensive(t *testing.T) {
	reg, err := tools.Offensive()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := reg.Get("run_module")
	if !ok {
		t.Fatal("run_module not in the offensive registry")
	}
	if !entry.InProcess {
		t.Fatal("run_module must be in-process (it drives the in-process engine)")
	}
}
