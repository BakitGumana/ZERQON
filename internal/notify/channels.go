// Package notify delivers task notifications over configured channels
// (plan: notify/, engine.notification_channels + notification_log). Webhook
// and log channels ship here; chat bridges attach the same interface.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ChannelKind is a delivery transport.
type ChannelKind string

const (
	KindWebhook ChannelKind = "webhook"
	KindLog     ChannelKind = "log"
)

// Event is one notification.
type Event struct {
	TaskID  string
	Kind    string // task_status | finding | budget | ...
	Subject string
	Body    string
}

// Store persists channels and the delivery log.
type Store interface {
	EnabledChannels(ctx context.Context, kind ChannelKind) ([]Channel, error)
	LogDelivery(ctx context.Context, channelID *string, taskID string, subject, status, errMsg string) error
	ListLog(ctx context.Context, taskID string, limit int) ([]Delivery, error)
}

// Channel is one configured destination.
type Channel struct {
	ID     string
	Name   string
	Kind   ChannelKind
	Config map[string]string // e.g. webhook: url, secret
}

// Delivery is one log row.
type Delivery struct {
	ID        int64
	ChannelID string
	TaskID    string
	Subject   string
	Status    string
	Error     string
	CreatedAt time.Time
}

// Notifier fans an event out to every enabled channel of the given kind.
type Notifier struct {
	store  Store
	client *http.Client
}

// New builds the notifier.
func New(store Store) *Notifier {
	return &Notifier{store: store, client: &http.Client{Timeout: 15 * time.Second}}
}

// Send delivers the event to all enabled webhook channels; every attempt is
// logged with its outcome. Failures never block the caller (notifications
// are best-effort by design).
func (n *Notifier) Send(ctx context.Context, ev Event) {
	channels, err := n.store.EnabledChannels(ctx, KindWebhook)
	if err != nil {
		return
	}
	for _, ch := range channels {
		status, errMsg := n.deliverWebhook(ctx, ch, ev)
		_ = n.store.LogDelivery(ctx, &ch.ID, ev.TaskID, ev.Subject, status, errMsg)
	}
}

func (n *Notifier) deliverWebhook(ctx context.Context, ch Channel, ev Event) (string, string) {
	url := strings.TrimSpace(ch.Config["url"])
	if url == "" {
		return "error", "webhook channel has no url"
	}
	payload, err := json.Marshal(map[string]any{
		"task_id": ev.TaskID,
		"kind":    ev.Kind,
		"subject": ev.Subject,
		"body":    ev.Body,
		"sent_at": time.Now().UTC(),
	})
	if err != nil {
		return "error", err.Error()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "error", err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	if secret := ch.Config["secret"]; secret != "" {
		req.Header.Set("X-Zerqon-Secret", secret)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return "error", err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "error", fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return "sent", ""
}
