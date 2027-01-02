package web

// The egress view (governance A2's console surface): the task's network
// posture, its audit file, and the last decisions it recorded. The audit
// file is written by the egress sidecar; this route reads it read-only.

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/google/uuid"
)

func (s *Server) registerEgress(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/tasks/{id}/egress", s.v2TaskEgress)
}

type egressEntry struct {
	TS     string   `json:"ts"`
	Kind   string   `json:"kind"`
	Host   string   `json:"host"`
	Port   string   `json:"port,omitempty"`
	IPs    []string `json:"ips,omitempty"`
	Detail string   `json:"detail,omitempty"`
}

type egressView struct {
	Net       string        `json:"net"`
	AuditPath string        `json:"audit_path,omitempty"`
	AuditRead bool          `json:"audit_readable"`
	Denied    int           `json:"denied"`
	Allowed   int           `json:"allowed"`
	Entries   []egressEntry `json:"entries"`
}

// v2TaskEgress reports the task's egress posture + the tail of its audit
// file (last 50 decisions, newest last). Posture is the live environment
// setting - the same call the runner makes.
func (s *Server) v2TaskEgress(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, err := uuid.Parse(taskID); err != nil {
		writeErr(w, http.StatusBadRequest, "task id must be a UUID")
		return
	}
	v := egressView{Net: string(sandbox.WorkerNetFromEnv()), Entries: []egressEntry{}}
	if v.Net == "" {
		v.Net = "allowlist"
	}
	if v.Net != "allowlist" {
		// The honest posture note: non-allowlist postures have no audit.
		v.Entries = append(v.Entries, egressEntry{
			Kind: "note", Detail: "posture is " + v.Net + " - no egress boundary is enforced for this run",
		})
		writeJSON(w, http.StatusOK, v)
		return
	}
	path := filepath.Join("data", "sandbox", "audit", taskID, "egress.jsonl")
	v.AuditPath = path
	// Two writers: the sandbox proxy, and the in-process tools' dial guard.
	entries, err := readEgressAudit(path)
	hostEntries, hostErr := readEgressAudit(egress.HostAuditPath(path))
	if os.IsNotExist(err) && hostErr == nil {
		err = nil
	}
	if err != nil {
		if os.IsNotExist(err) {
			v.Entries = append(v.Entries, egressEntry{
				Kind: "note", Detail: "no egress decisions recorded for this task (either nothing was denied/allowed yet, or the run predates enforcement)",
			})
			writeJSON(w, http.StatusOK, v)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	v.AuditRead = true
	v.Entries = append(v.Entries, entries...)
	if len(hostEntries) > 0 {
		v.Entries = append(v.Entries, hostEntries...)
		sort.SliceStable(v.Entries, func(i, j int) bool {
			a, _ := time.Parse(time.RFC3339Nano, v.Entries[i].TS)
			b, _ := time.Parse(time.RFC3339Nano, v.Entries[j].TS)
			return a.Before(b)
		})
	}
	for _, e := range v.Entries {
		switch e.Kind {
		case "deny":
			v.Denied++
		case "allow":
			v.Allowed++
		}
	}
	// Newest last in the file; the console wants newest first - tail 50.
	if len(v.Entries) > 50 {
		v.Entries = v.Entries[len(v.Entries)-50:]
	}
	for i, j := 0, len(v.Entries)-1; i < j; i, j = i+1, j-1 {
		v.Entries[i], v.Entries[j] = v.Entries[j], v.Entries[i]
	}
	writeJSON(w, http.StatusOK, v)
}

// readEgressAudit parses one audit file, skipping lines it cannot read.
func readEgressAudit(path string) ([]egressEntry, error) {
	f, err := os.Open(path) //nolint:gosec // path is built from the validated uuid
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []egressEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e egressEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
