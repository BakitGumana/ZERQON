package egress

// The audit trail: one JSONL line per egress decision, append-only. The file
// lives OUTSIDE the worker's mounts - the worker cannot read, truncate or
// forge it. The console reads the same file for the task's egress view.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry is one egress decision.
type AuditEntry struct {
	TS       time.Time `json:"ts"`
	Kind     string    `json:"kind"` // allow | deny | error
	Host     string    `json:"host"`
	Port     string    `json:"port,omitempty"`
	IPs      []string  `json:"ips,omitempty"`
	Sent     int64     `json:"sent,omitempty"`     // client -> target, on allow lines
	Received int64     `json:"received,omitempty"` // target -> client, on allow lines
	Detail   string    `json:"detail,omitempty"`
}

// Audit appends entries to a JSONL file. A nil Audit is a valid no-op
// (tests), but production always opens one.
type Audit struct {
	mu sync.Mutex
	f  *os.File
}

// OpenAudit opens (creating if needed) the audit file for appending with
// 0600 perms, creating the parent directory as needed.
func OpenAudit(path string) (*Audit, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Audit{f: f}, nil
}

// Log appends one entry. Write failures are swallowed on purpose: an audit
// hiccup must never turn into a worker-visible error, and the in-memory
// violation list still records deny decisions.
func (a *Audit) Log(e AuditEntry) {
	if a == nil || a.f == nil {
		return
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = a.f.Write(append(b, '\n'))
}

// Close releases the file.
func (a *Audit) Close() error {
	if a == nil || a.f == nil {
		return nil
	}
	return a.f.Close()
}

// HostAuditPath is where refusals made on the console host are logged: beside
// the sandbox proxy's file, never in it. The proxy appends from inside a
// container, and two writers across that mount could tear each other's lines.
func HostAuditPath(proxyAudit string) string {
	if proxyAudit == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(proxyAudit), "host.jsonl")
}

// HostDenyLog returns a callback that records refused host-side dials next to
// proxyAudit. Nil when there is no audit file to sit beside.
func HostDenyLog(proxyAudit string) func(host, port string, err error) {
	path := HostAuditPath(proxyAudit)
	if path == "" {
		return nil
	}
	var mu sync.Mutex
	return func(host, port string, derr error) {
		mu.Lock()
		defer mu.Unlock()
		a, err := OpenAudit(path) // opened per refusal: they are rare, and no handle outlives the run
		if err != nil {
			log.Printf("egress: log refused dial to %s: %v", host, err)
			return
		}
		defer func() { _ = a.Close() }()
		a.Log(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: derr.Error()})
	}
}
