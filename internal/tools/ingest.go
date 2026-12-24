package tools

// ingest_scan_output (B3): the worker ran nuclei/httpx/nmap in the sandbox
// and now brings the RESULTS into the campaign - hosts and URLs become
// assets, hits become facts and candidate findings through the same
// program-owned path as everything else (fingerprint, verdict, dedup are
// never the model's to set).

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const ingestMaxFile = 20 << 20 // 20 MiB per scan output file

// FindingSubmitter is the minimal finding path an ingest tool needs. The
// orchestrator adapts the evidence verifier to it; tests use in-memory fakes.
type FindingSubmitter interface {
	SubmitFinding(ctx context.Context, c FindingCandidate) (id string, err error)
}

// FindingCandidate is one tool-proposed finding. The sink decides severity
// floors, fingerprints, verdicts and dedup - the tool only proposes.
// Remediation is the tool's own fix text when it has one; the sink labels
// the source and falls back to the catalog otherwise.
type FindingCandidate struct {
	Module      string
	Title       string
	Severity    string
	Detail      string
	Remediation string
	URL         string
}

type IngestScanOutput struct{}

func (IngestScanOutput) Name() string { return "ingest_scan_output" }
func (IngestScanOutput) Risk() Risk   { return RiskWrite }

func (IngestScanOutput) Summary() string {
	return "ingest a scan tool's output file from the task dir (nuclei JSONL | httpx JSONL | nmap XML) into assets, facts and candidate findings"
}

func (IngestScanOutput) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "path": {"type": "string", "description": "path INSIDE the task dir, e.g. /task/nuclei.jsonl"},
    "format": {"type": "string", "enum": ["nuclei", "httpx", "nmap"]}
  },
  "required": ["path", "format"]
}`)
}

type ingestArgs struct {
	Path   string `json:"path"`
	Format string `json:"format"`
}

func (t IngestScanOutput) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a ingestArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil {
		return nil, uerr
	}
	a.Path, a.Format = strings.TrimSpace(a.Path), strings.ToLower(strings.TrimSpace(a.Format))
	if a.Path == "" || a.Format == "" {
		return nil, fmt.Errorf("ingest_scan_output: path and format are required")
	}
	if env == nil || env.Graph == nil {
		return nil, fmt.Errorf("ingest_scan_output: no graph wired in this tier")
	}

	// Confined to the task dir, like every file tools. A "/task/..." path
	// (the container's view) maps onto the task dir; relative paths too.
	p := a.Path
	if p == "/task" || strings.HasPrefix(p, "/task/") {
		p = filepath.Join(env.TaskDir, strings.TrimPrefix(p, "/task"))
	} else if !filepath.IsAbs(p) {
		p = filepath.Join(env.TaskDir, p)
	}
	clean := filepath.Clean(p)
	if env.TaskDir != "" && !strings.HasPrefix(clean, filepath.Clean(env.TaskDir)) {
		return nil, fmt.Errorf("ingest_scan_output: %q escapes the task dir", a.Path)
	}
	fi, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if fi.Size() > ingestMaxFile {
		return nil, fmt.Errorf("ingest_scan_output: %s is %d bytes (cap %d)", a.Path, fi.Size(), ingestMaxFile)
	}
	f, err := os.Open(clean) //nolint:gosec // path confined above
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var n int
	var errs []string
	br := bufio.NewReader(f)
	switch a.Format {
	case "nuclei":
		n, errs = ingestNuclei(ctx, env, br)
	case "httpx":
		n, errs = ingestHTTPX(ctx, env, br)
	case "nmap":
		n, errs = ingestNmap(ctx, env, br)
	default:
		return nil, fmt.Errorf("ingest_scan_output: unknown format %q (nuclei|httpx|nmap)", a.Format)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "ingested %d record(s) from %s (%s)\n", n, a.Path, a.Format)
	for _, e := range errs {
		fmt.Fprintf(&b, "  skipped: %s\n", e)
	}
	// One durable fact so the planner sees the tool ran and what it yielded.
	summary := fmt.Sprintf("%s output: %d record(s) ingested", a.Format, n)
	if _, ferr := env.Graph.RecordFact(ctx, env.TaskID, env.IntentID, summary, b.String(), "tool:"+ingestToolName(a.Format)); ferr != nil {
		fmt.Fprintf(&b, "  (fact not recorded: %v)\n", ferr)
	}
	return &Result{Summary: summary, Output: []byte(b.String())}, nil
}

func ingestToolName(format string) string {
	return "ingest_scan_output(" + format + ")"
}

// ---- nuclei JSONL ------------------------------------------------------

type nucleiRecord struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Remediation string   `json:"remediation"`
		Tags        []string `json:"tags"`
	} `json:"info"`
	Classification *struct {
		CVEID       []string `json:"cve-id"`
		CWEID       []string `json:"cwe-id"`
		CVSSMetrics *struct {
			CVSSScore any `json:"base-score"`
		} `json:"cvss-metrics"`
	} `json:"classification"`
}

func ingestNuclei(ctx context.Context, env *Env, r *bufio.Reader) (int, []string) {
	count, errs := 0, []string(nil)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var rec nucleiRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			errs = append(errs, "bad json: "+truncate(err.Error(), 120))
			continue
		}
		// Host/matched-at become assets (program computes kind + dedup).
		for _, raw := range []string{rec.Host, rec.MatchedAt} {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if _, _, err := env.Graph.Observe(ctx, env.TaskID, "", raw); err != nil {
				errs = append(errs, "asset "+truncate(raw, 80)+": "+truncate(err.Error(), 100))
			}
		}
		severity := normalizeSeverity(rec.Info.Severity)
		title := rec.Info.Name
		if title == "" {
			title = rec.TemplateID
		}
		if title == "" {
			continue
		}
		detail := rec.Info.Description
		if len(rec.Info.Tags) > 0 {
			detail += "\ntags: " + strings.Join(rec.Info.Tags, ", ")
		}
		if env.Findings != nil {
			if _, err := env.Findings.SubmitFinding(ctx, FindingCandidate{
				Module:      "nuclei",
				Title:       title,
				Severity:    severity,
				Detail:      detail,
				Remediation: strings.TrimSpace(rec.Info.Remediation),
				URL:         firstNonEmpty(rec.MatchedAt, rec.Host),
			}); err != nil {
				errs = append(errs, "finding "+title+": "+truncate(err.Error(), 100))
				continue
			}
		}
		count++
	}
	return count, errs
}

// ---- httpx JSONL -------------------------------------------------------

type httpxRecord struct {
	URL          string   `json:"url"`
	Host         string   `json:"host"`
	StatusCode   int      `json:"status-code"`
	Title        string   `json:"title"`
	Technologies []string `json:"technologies"`
	WebServer    string   `json:"webserver"`
}

func ingestHTTPX(ctx context.Context, env *Env, r *bufio.Reader) (int, []string) {
	count, errs := 0, []string(nil)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var rec httpxRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			errs = append(errs, "bad json: "+truncate(err.Error(), 120))
			continue
		}
		for _, raw := range []string{rec.URL, rec.Host} {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if _, _, err := env.Graph.Observe(ctx, env.TaskID, "", raw); err != nil {
				errs = append(errs, "asset "+truncate(raw, 80)+": "+truncate(err.Error(), 100))
			}
		}
		detail := fmt.Sprintf("status %d", rec.StatusCode)
		if rec.Title != "" {
			detail += ", title " + rec.Title
		}
		if rec.WebServer != "" {
			detail += ", server " + rec.WebServer
		}
		if len(rec.Technologies) > 0 {
			detail += ", tech: " + strings.Join(rec.Technologies, ", ")
		}
		if _, ferr := env.Graph.RecordFact(ctx, env.TaskID, env.IntentID,
			"httpx: "+firstNonEmpty(rec.URL, rec.Host), detail, "tool:ingest_scan_output(httpx)"); ferr != nil {
			errs = append(errs, "fact: "+truncate(ferr.Error(), 100))
			continue
		}
		count++
	}
	return count, errs
}

// ---- nmap XML ----------------------------------------------------------

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports struct {
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

func ingestNmap(ctx context.Context, env *Env, r *bufio.Reader) (int, []string) {
	data, err := readAll(r)
	if err != nil {
		return 0, []string{truncate(err.Error(), 160)}
	}
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return 0, []string{"bad xml: " + truncate(err.Error(), 160)}
	}
	count, errs := 0, []string(nil)
	for _, h := range run.Hosts {
		host := ""
		for _, a := range h.Addresses {
			if a.Addr != "" {
				host = a.Addr
				break
			}
		}
		if host == "" {
			continue
		}
		if _, _, err := env.Graph.Observe(ctx, env.TaskID, "", host); err != nil {
			errs = append(errs, "asset "+host+": "+truncate(err.Error(), 100))
		}
		var open []string
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				// Honest nmap semantics: only OPEN is a fact. Everything
				// else (filtered/closed) is inconclusive, never evidence.
				continue
			}
			open = append(open, p.PortID+"/"+p.Protocol)
		}
		if len(open) == 0 {
			continue
		}
		if _, ferr := env.Graph.RecordFact(ctx, env.TaskID, env.IntentID,
			"nmap: "+host+" open ports", strings.Join(open, ", "), "tool:ingest_scan_output(nmap)"); ferr != nil {
			errs = append(errs, "fact: "+truncate(ferr.Error(), 100))
			continue
		}
		count++
	}
	return count, errs
}

// ---- shared ------------------------------------------------------------

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func readAll(r *bufio.Reader) ([]byte, error) {
	var out []byte
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			if len(out) > ingestMaxFile {
				return nil, fmt.Errorf("nmap xml exceeds the %d byte cap", ingestMaxFile)
			}
		}
		if err != nil {
			if err.Error() == "EOF" {
				return out, nil
			}
			return out, err
		}
	}
}
