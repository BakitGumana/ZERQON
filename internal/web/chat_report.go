package web

// reportTool is the chat agent's window into the report generator: read the
// stored AI narrative or run the advisory narrative pass on a scan (or a v2
// task - task id == scan id). The pass is the SAME one the Export screen's
// narrative card calls, so the evidence store is merged and the stored
// narrative rides every download (md/html/json/pdf/docx) without
// regenerating. Advisory only: it never changes a verdict, severity or
// confidence, and the tool says so honestly when no model is configured.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

type reportTool struct {
	srv         *Server
	workspaceID string
}

func (t *reportTool) Name() string { return "report" }

// RiskWrite: generate runs a model pass and writes the stored narrative on
// the scan row. Read actions (get) do not mutate, but a single risk level
// keeps the tool's declaration conservative.
func (t *reportTool) Risk() tools.Risk { return tools.RiskWrite }

func (t *reportTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "scan_id": {"type": "string", "description": "scan or v2 task id; omit for the newest completed scan in the session's workspace"},
    "action":  {"type": "string", "enum": ["get", "generate"], "description": "generate (default) runs the advisory report-narrative pass and stores it on the scan; get reads the stored narrative"}
  }
}`)
}

func (t *reportTool) Run(ctx context.Context, env *tools.Env, args json.RawMessage) (*tools.Result, error) {
	var a struct {
		ScanID string `json:"scan_id"`
		Action string `json:"action"`
	}
	if len(args) > 0 {
		_ = json.Unmarshal(args, &a)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "generate"
	}
	if action != "get" && action != "generate" {
		msg := fmt.Sprintf("report: unknown action %q - use get or generate", action)
		return &tools.Result{Summary: msg, Output: []byte(msg)}, nil
	}
	if t.srv == nil || t.srv.Store == nil {
		msg := "report: no findings store is wired in this session"
		return &tools.Result{Summary: msg, Output: []byte(msg)}, nil
	}
	scanID := strings.TrimSpace(a.ScanID)
	var target string
	if scanID == "" {
		row, err := t.defaultScan()
		if err != nil {
			return nil, err
		}
		if row == nil {
			msg := "no scans recorded yet - run a scan or a v2 campaign first"
			return &tools.Result{Summary: "no scan to report on", Output: []byte(msg)}, nil
		}
		scanID, target = row.ID, row.Target
	} else if row, err := t.srv.Store.GetScan(scanID); err == nil && row != nil {
		target = row.Target
	} else {
		msg := fmt.Sprintf("scan %s does not exist - call the findings tool or check the scan id", scanID)
		return &tools.Result{Summary: "unknown scan " + scanID, Output: []byte(msg)}, nil
	}
	if target == "" {
		target = scanID
	}
	reportPath := "/api/scans/" + scanID + "/report?format=md"

	if action == "get" {
		narr, err := t.srv.Store.GetScanNarrative(scanID)
		if err != nil {
			return nil, err
		}
		body, _ := json.Marshal(map[string]any{
			"scan_id": scanID, "target": target, "narrative": narr,
			"report_path": reportPath,
			"formats":     []string{"md", "html", "json", "pdf", "docx"},
			"advisory":    true,
		})
		if narr == nil {
			return &tools.Result{
				Summary: fmt.Sprintf("no report narrative stored yet for %s", target),
				Output:  body,
			}, nil
		}
		return &tools.Result{
			Summary: fmt.Sprintf("stored AI report narrative for %s (advisory, model %s)", target, firstOr(narr.Model, "unknown")),
			Output:  body,
		}, nil
	}

	narr, err := t.srv.generateScanNarrative(ctx, scanID)
	if err != nil {
		msg := err.Error()
		var aerr *analysisError
		if errors.As(err, &aerr) {
			msg = aerr.msg
		}
		body, _ := json.Marshal(map[string]any{
			"scan_id": scanID, "target": target, "error": msg,
		})
		return &tools.Result{
			Summary: fmt.Sprintf("report narrative unavailable for %s: %s", target, msg),
			Output:  body,
		}, nil
	}
	body, _ := json.Marshal(map[string]any{
		"scan_id": scanID, "target": target, "stored": true,
		"narrative":   narr,
		"model":       narr.Model,
		"report_path": reportPath,
		"formats":     []string{"md", "html", "json", "pdf", "docx"},
		"advisory":    true,
		"note":        "AI-GENERATED advisory narrative over v1 findings, chat drafts and v2 evidence-store findings; stored on the scan so every report download carries it; it never changes a verdict",
	})
	return &tools.Result{
		Summary: fmt.Sprintf("AI report narrative generated and stored for %s (advisory, %d observations)", target, len(narr.KeyObservations)),
		Output:  body,
	}, nil
}

// defaultScan resolves the session's default scan: the workspace's newest
// completed scan (the Export baseline), else the workspace's newest scan
// (a campaign still running has findings too), else the newest scan overall.
func (t *reportTool) defaultScan() (*storage.ScanRow, error) {
	st := t.srv.Store
	if latest, err := st.LatestWorkspaceScan(t.workspaceID); err == nil && latest != nil {
		return latest, nil
	}
	if scans, err := st.ListWorkspaceScans(t.workspaceID, 5); err == nil && len(scans) > 0 {
		return &scans[0], nil
	}
	scans, err := st.ListScans(1)
	if err != nil {
		return nil, err
	}
	if len(scans) == 0 {
		return nil, nil
	}
	return &scans[0], nil
}
