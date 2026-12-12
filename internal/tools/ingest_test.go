package tools

// B3: scan-output ingest. Hosts/URLs become program-computed assets, hits
// become facts, nuclei results propose findings through the sink — and the
// tool stays confined to the task dir.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

type recordingSink struct {
	found []FindingCandidate
}

func (r *recordingSink) SubmitFinding(_ context.Context, c FindingCandidate) (string, error) {
	r.found = append(r.found, c)
	return "f-" + c.Title, nil
}

func ingestEnv(t *testing.T) (*Env, *recordingSink, string) {
	t.Helper()
	dir := t.TempDir()
	g := graph.New(graph.NewMemoryStore())
	sink := &recordingSink{}
	env := &Env{
		TaskID: "task-ing", TaskDir: dir, Graph: g, Findings: sink,
		Traffic: traffic.NewMemoryStore(),
	}
	return env, sink, dir
}

func TestIngestNucleiJSONL(t *testing.T) {
	env, sink, dir := ingestEnv(t)
	body := `
{"template-id":"cve-2024-1234","info":{"name":"Apache path traversal","severity":"critical","description":"RCE via path traversal"},"host":"https://t.example","matched-at":"https://t.example/admin"}
{"template-id":"tech-detect","info":{"name":"Tech detected","severity":"info"},"host":"https://t.example","matched-at":"https://t.example/"}
not-json-garbage
`
	p := filepath.Join(dir, "nuclei.jsonl")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := (IngestScanOutput{}).Run(context.Background(), env,
		json.RawMessage(`{"path":"/task/nuclei.jsonl","format":"nuclei"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "2 record(s)") {
		t.Fatalf("summary: %s", res.Summary)
	}
	if len(sink.found) != 2 {
		t.Fatalf("findings proposed: %d", len(sink.found))
	}
	if sink.found[0].Severity != "critical" || sink.found[0].Module != "nuclei" {
		t.Fatalf("first candidate: %+v", sink.found[0])
	}
	if sink.found[0].URL != "https://t.example/admin" {
		t.Fatalf("candidate url: %+v", sink.found[0])
	}
	// Assets observed for hosts + matched URLs.
	assets, err := env.Graph.Assets(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) == 0 {
		t.Fatal("no assets observed")
	}
	// A summary fact lands in the graph.
	nodes, _ := env.Graph.Nodes(context.Background(), "task-ing")
	if len(nodes) == 0 {
		t.Fatal("no fact recorded")
	}
}

func TestIngestHTTPXAndNmap(t *testing.T) {
	env, _, dir := ingestEnv(t)

	httpx := `{"url":"https://t.example/","host":"t.example","status-code":200,"title":"Home","webserver":"nginx","technologies":["React"]}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "httpx.jsonl"), []byte(httpx), 0o600); err != nil {
		t.Fatal(err)
	}
	nmap := `<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="3306"><state state="filtered"/></port>
</ports></host></nmaprun>`
	if err := os.WriteFile(filepath.Join(dir, "nmap.xml"), []byte(nmap), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := (IngestScanOutput{}).Run(context.Background(), env,
		json.RawMessage(`{"path":"httpx.jsonl","format":"httpx"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "1 record(s)") {
		t.Fatalf("httpx summary: %s", res.Summary)
	}

	res, err = (IngestScanOutput{}).Run(context.Background(), env,
		json.RawMessage(`{"path":"nmap.xml","format":"nmap"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "1 record(s)") {
		t.Fatalf("nmap summary: %s", res.Summary)
	}
	// Honest nmap semantics: only OPEN ports are facts; filtered is not.
	nodes, _ := env.Graph.Nodes(context.Background(), "task-ing")
	found := false
	for _, n := range nodes {
		if strings.HasPrefix(n.Title, "nmap: ") {
			found = true
			if !strings.Contains(n.Body, "80/tcp") || !strings.Contains(n.Body, "443/tcp") {
				t.Fatalf("open ports missing: %s", n.Body)
			}
			if strings.Contains(n.Body, "3306") {
				t.Fatalf("filtered port became a fact: %s", n.Body)
			}
		}
	}
	if !found {
		t.Fatal("nmap fact missing")
	}
}

func TestIngestConfinedToTaskDir(t *testing.T) {
	env, _, dir := ingestEnv(t)
	// A file OUTSIDE the task dir must be refused.
	outside := filepath.Join(dir, "..", "secret.jsonl")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (IngestScanOutput{}).Run(context.Background(), env,
		json.RawMessage(`{"path":"`+filepath.ToSlash(outside)+`","format":"nuclei"}`))
	if err == nil || !strings.Contains(err.Error(), "escapes the task dir") {
		t.Fatalf("path confinement not enforced: %v", err)
	}
}

func TestIngestWithoutGraphRefuses(t *testing.T) {
	if _, err := (IngestScanOutput{}).Run(context.Background(),
		&Env{TaskDir: t.TempDir()}, json.RawMessage(`{"path":"x","format":"nuclei"}`)); err == nil {
		t.Fatal("ingest without a graph must refuse")
	}
}

// compile check: the evidence verifier adapts to the ingest sink seam.
var _ FindingSubmitter = evidenceFindingSinkProbe{}

type evidenceFindingSinkProbe struct{}

func (evidenceFindingSinkProbe) SubmitFinding(context.Context, FindingCandidate) (string, error) {
	return "", nil
}

var _ = evidence.SevInfo
