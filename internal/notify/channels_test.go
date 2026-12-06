package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type memStore struct {
	mu         sync.Mutex
	channels   []Channel
	deliveries []Delivery
}

func (m *memStore) EnabledChannels(ctx context.Context, kind ChannelKind) ([]Channel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Channel
	for _, ch := range m.channels {
		if ch.Kind == kind {
			out = append(out, ch)
		}
	}
	return out, nil
}

func (m *memStore) LogDelivery(ctx context.Context, channelID *string, taskID string, subject, status, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int64(len(m.deliveries) + 1)
	if channelID != nil {
		// copy the value
		v := *channelID
		channelID = &v
	}
	m.deliveries = append(m.deliveries, Delivery{ID: id, ChannelID: deref(channelID), TaskID: taskID, Subject: subject, Status: status, Error: errMsg})
	return nil
}

func (m *memStore) ListLog(ctx context.Context, taskID string, limit int) ([]Delivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Delivery(nil), m.deliveries...), nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestWebhookDeliveryIsLoggedWithOutcome(t *testing.T) {
	var gotSecret string
	var gotPayload map[string]any
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSecret = r.Header.Get("X-Zerqon-Secret")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer failing.Close()

	store := &memStore{channels: []Channel{
		{ID: "ch-ok", Name: "hooks-ok", Kind: KindWebhook, Config: map[string]string{"url": ok.URL, "secret": "s3cret"}},
		{ID: "ch-bad", Name: "hooks-bad", Kind: KindWebhook, Config: map[string]string{"url": failing.URL}},
		{ID: "ch-dead", Name: "unroutable", Kind: KindWebhook, Config: map[string]string{"url": "http://127.0.0.1:1/x"}},
	}}
	n := New(store)
	n.Send(context.Background(), Event{TaskID: "task-1", Kind: "task_status", Subject: "done", Body: "11 findings"})

	if gotSecret != "s3cret" {
		t.Fatalf("webhook secret = %q", gotSecret)
	}
	if gotPayload["task_id"] != "task-1" || gotPayload["subject"] != "done" {
		t.Fatalf("payload = %+v", gotPayload)
	}

	log, _ := store.ListLog(context.Background(), "task-1", 10)
	if len(log) != 3 {
		t.Fatalf("deliveries = %d, want 3 (one per channel)", len(log))
	}
	byChannel := map[string]string{}
	for _, d := range log {
		byChannel[d.ChannelID] = d.Status
	}
	if byChannel["ch-ok"] != "sent" || byChannel["ch-bad"] != "error" || byChannel["ch-dead"] != "error" {
		t.Fatalf("log = %+v", log)
	}
}
