// Package notify posts scan-completion summaries to a webhook: generic
// JSON, Discord, or Slack payload shapes. Delivery is best-effort — a
// notification failure is logged by the caller, never fatal to the scan.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Summary is one completion event.
type Summary struct {
	Event  string         `json:"event"` // scan_finish
	Target string         `json:"target"`
	Status string         `json:"status"`
	Counts map[string]int `json:"counts"`
	Risk   int            `json:"risk"`
}

// Message renders the human one-liner for chat payloads.
func (s Summary) Message() string {
	if s.Counts["critical"] > 0 {
		return fmt.Sprintf("Roast My Website: scan of %s finished (%s) — %d CRITICAL finding(s), risk %d/100",
			s.Target, s.Status, s.Counts["critical"], s.Risk)
	}
	return fmt.Sprintf("Roast My Website: scan of %s finished (%s) — %d findings, risk %d/100",
		s.Target, s.Status, len(s.Counts), s.Risk)
}

// Fire posts the summary to the webhook in the requested style
// (generic|discord|slack) with a short timeout.
func Fire(webhook, kind string, s Summary) error {
	if strings.TrimSpace(webhook) == "" {
		return nil
	}
	kind = strings.ToLower(kind)
	var payload []byte
	var err error
	switch kind {
	case "discord":
		payload, err = json.Marshal(map[string]string{"content": s.Message()})
	case "slack":
		payload, err = json.Marshal(map[string]string{"text": s.Message()})
	default:
		payload, err = json.Marshal(s)
	}
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Post(webhook, "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook answered %d", resp.StatusCode)
	}
	return nil
}
