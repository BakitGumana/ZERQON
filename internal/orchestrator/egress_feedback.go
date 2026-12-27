package orchestrator

// Egress-denial feedback (Phase 2.2): blocked egress should feed back into
// the agent's prompts; the campaign runs behind an allowlist proxy whose
// every decision lands in the task's JSONL audit file, but a denied dial
// only ever surfaced in the console's egress view - the planner never saw
// that a worker tried to reach a host the boundary refused. A deny is a
// dual signal: a worker chasing an SSRF lead (a payload trying to reach an
// attacker-controlled host - strong lead) or target content pushing an
// instruction the boundary refused (prompt-injection attempt). This loop
// tails the audit file, aggregates fresh deny lines per host, and records
// one fact per host per window - which wakes the planner for free through
// the graph's wake wiring, exactly like the OOB facts.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/egress"
)

// egressFactTitle is the title the denial poller stamps on every fact - the
// contract the case file renderer filters on (facts carry no kind
// discriminator beyond NodeFact, so the title IS the type).
const egressFactTitle = "Egress denied"

// egressFactDepth caps how many denial facts the case file renders.
const egressFactDepth = 8

// egressDenialAgg is one host's deny window: how many attempts the fresh
// audit lines carry, and the latest line's port/detail for the fact body.
type egressDenialAgg struct {
	host  string
	count int
	last  egress.AuditEntry
}

// egressLoop polls the task's egress audit for fresh deny lines until the
// run context ends. One goroutine per engine; the interval is
// Config.EgressPollInterval (tests shrink it).
func (e *Engine) egressLoop(ctx context.Context) {
	interval := e.cfg.EgressPollInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.pollEgressDenials(ctx)
		}
	}
}

// pollEgressDenials consumes the fresh deny entries the seam reports and
// records ONE fact per denied host per window (deduped: N denies of one
// host in one window are one fact carrying the count). RecordFact's write
// notifies through the graph wake wiring, so a denial fact wakes the
// planner. A record failure is logged, never fatal.
func (e *Engine) pollEgressDenials(ctx context.Context) {
	if e.deps.EgressDenials == nil {
		return
	}
	entries := e.deps.EgressDenials()
	if len(entries) == 0 {
		return
	}
	e.mu.Lock()
	taskID := ""
	if e.task != nil {
		taskID = e.task.ID
	}
	e.mu.Unlock()
	if taskID == "" {
		return // not running yet: nothing to attribute a fact to
	}
	// Aggregate per host, keeping first-seen order so the facts render
	// deterministically.
	var order []string
	byHost := map[string]*egressDenialAgg{}
	for _, en := range entries {
		host := strings.ToLower(strings.TrimSpace(en.Host))
		if host == "" {
			continue
		}
		d := byHost[host]
		if d == nil {
			d = &egressDenialAgg{host: host}
			byHost[host] = d
			order = append(order, host)
		}
		d.count++
		d.last = en
	}
	for _, host := range order {
		e.recordEgressDenial(ctx, taskID, byHost[host])
	}
}

// recordEgressDenial writes one host's aggregated window as a durable fact
// plus a console trace. The fact body is code-derived (host, count, latest
// port/detail) - never model prose.
func (e *Engine) recordEgressDenial(ctx context.Context, taskID string, d *egressDenialAgg) {
	body := fmt.Sprintf("host %s: %d denied attempt(s)", d.host, d.count)
	if detail := strings.TrimSpace(d.last.Detail); detail != "" {
		port := strings.TrimSpace(d.last.Port)
		if port != "" {
			body += " (latest: port " + port + " - " + detail + ")"
		} else {
			body += " (latest: " + detail + ")"
		}
	}
	if _, err := e.deps.Graph.RecordFact(ctx, taskID, "", egressFactTitle, body, "engine"); err != nil {
		log.Printf("orchestrator: record egress denial task=%s host=%s: %v", taskID, d.host, err)
	}
	raw := []byte(`{}`)
	if b, err := json.Marshal(map[string]any{
		"host": d.host, "count": d.count, "detail": d.last.Detail, "port": d.last.Port,
	}); err == nil {
		raw = b
	}
	if err := e.deps.Graph.AddTrace(ctx, &core.Trace{
		TaskID: taskID,
		Role:   "system", Kind: "egress_denied", Tool: "egress", Payload: raw,
	}); err != nil {
		log.Printf("orchestrator: persist egress denial trace task=%s host=%s: %v", taskID, d.host, err)
	}
}

// egressAuditTail returns a seam that reads the task's egress JSONL audit
// file incrementally: each call returns the DENY entries appended since the
// previous call. A missing file reads as no denials (the boundary may not
// be up yet); a truncated file restarts from the beginning (never misses a
// denial because the tail grew backwards).
func egressAuditTail(path string) func() []egress.AuditEntry {
	var off int64
	return func() []egress.AuditEntry {
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer func() { _ = f.Close() }()
		fi, err := f.Stat()
		if err != nil || fi.Size() < off {
			off = 0 // truncated/rotated: reread from the start
		}
		if _, err := f.Seek(off, 0); err != nil {
			return nil
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		var out []egress.AuditEntry
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var en egress.AuditEntry
			if json.Unmarshal(line, &en) != nil {
				continue // a partial trailing line lands next poll
			}
			off += int64(len(line)) + 1
			if en.Kind == "deny" {
				out = append(out, en)
			}
		}
		return out
	}
}
