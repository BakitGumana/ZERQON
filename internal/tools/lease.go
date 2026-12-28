package tools

// wait_for_lease: the pass waits (server-side, no Bash sleep) for a host's
// per-task mutation lease to free up instead of failing into a busy host.
// The lock itself stays code-enforced - the claim gate still serializes
// mutating intents; this tool only removes the friction of retry loops.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

const (
	leaseWaitDefault = 120 * time.Second
	leaseWaitCap     = 300 * time.Second
	leasePollEvery   = 2 * time.Second
)

// waitForLeaseTool polls the campaign's live mutation leases.
type waitForLeaseTool struct{}

func (t *waitForLeaseTool) Name() string { return "wait_for_lease" }
func (t *waitForLeaseTool) Risk() Risk   { return RiskRead }
func (t *waitForLeaseTool) Summary() string {
	return "Wait (bounded, without burning turns on sleep) until a host's per-task mutation lease frees up - then continue with your state-changing work."
}
func (t *waitForLeaseTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "host":      {"type": "string", "description": "the hostname whose mutation lease to wait for (url or bare host)"},
    "max_wait_s": {"type": "integer", "description": "maximum seconds to wait, 1-300 (default 120)"}
  },
  "required": ["host"]
}`)
}

func (t *waitForLeaseTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		Host     string `json:"host"`
		MaxWaitS int    `json:"max_wait_s"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("wait_for_lease: %w", err)
	}
	host := normalizeWaitHost(a.Host)
	if host == "" {
		return nil, fmt.Errorf("wait_for_lease: host is required")
	}
	if env == nil || env.Graph == nil {
		return nil, fmt.Errorf("wait_for_lease: no campaign graph wired - lease status is unavailable")
	}
	maxWait := leaseWaitDefault
	if a.MaxWaitS > 0 {
		maxWait = time.Duration(a.MaxWaitS) * time.Second
		if maxWait > leaseWaitCap {
			maxWait = leaseWaitCap
		}
	}
	deadline := time.Now().Add(maxWait)
	for {
		free, holder, err := leaseFree(ctx, env.Graph, env.TaskID, host)
		if err != nil {
			return nil, fmt.Errorf("wait_for_lease: %w", err)
		}
		if free {
			return &Result{
				Summary: fmt.Sprintf("host %s is free of mutation leases - continue", host),
				Output:  []byte(fmt.Sprintf("host %s free (waited %ds)%s", host, int(maxWait.Seconds())-int(time.Until(deadline).Seconds()), holderNote(holder))),
			}, nil
		}
		if time.Now().After(deadline) {
			return &Result{
				Summary: fmt.Sprintf("host %s is still leased by %s after %s - plan read-only work or re-queue this step", host, holder, maxWait),
				Output:  []byte(fmt.Sprintf("still leased: host %s held by %s (deadline %s elapsed)", host, holder, maxWait)),
			}, nil
		}
		select {
		case <-time.After(leasePollEvery):
		case <-ctx.Done():
			return &Result{
				Summary: fmt.Sprintf("wait cancelled while host %s was leased by %s", host, holder),
				Output:  []byte("cancelled mid-wait"),
			}, nil
		}
	}
}

// leaseFree reports whether no live lease covers the host, and who held it.
func leaseFree(ctx context.Context, g *graph.Service, taskID, host string) (bool, string, error) {
	leases, err := g.MutationLeases(ctx, taskID)
	if err != nil {
		return false, "", err
	}
	for _, l := range leases {
		if strings.EqualFold(strings.TrimSpace(l.Host), host) && l.Expires.After(time.Now().UTC()) {
			return false, l.Owner + "/" + l.IntentID, nil
		}
	}
	return true, "", nil
}

func holderNote(holder string) string {
	if holder == "" {
		return ""
	}
	return " (last held by " + holder + ")"
}

// normalizeWaitHost reduces a URL, host:port or bare hostname to the hostname
// the lease keys on (the orchestrator's normalizeHost shape).
func normalizeWaitHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	h := u.Hostname()
	if h == "" {
		h = u.Host
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
}
